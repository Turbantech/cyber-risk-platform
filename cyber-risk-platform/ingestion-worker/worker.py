"""
Ingestion Worker — Enterprise Cyber Risk Orchestration Platform (Phase 0)

Invoked on a schedule (see .github/workflows/ingestion-schedule.yml). Writes
directly to Postgres using the Supabase service-role key, which bypasses RLS
— this is the one component in the system allowed to do that, because it's
the one component that must legitimately write across every tenant.

Fetch/CVSS-lookup logic below is a direct port of the original MVP script
(cyber_risk_automation.py) — same sources, same defaults. Everything after
that (classification against a tenant's own rules, scoring, writing into the
multi-tenant schema, audit logging) is new, replacing the MVP's single Excel
workbook with per-tenant database rows.
"""

import logging
import os
from datetime import datetime, timezone, date

import certifi
import requests
from dotenv import load_dotenv
from supabase import create_client

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)s  %(message)s")
log = logging.getLogger("ingestion_worker")

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_ROLE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
LOOKBACK_DAYS = int(os.environ.get("LOOKBACK_DAYS", "10"))

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

db = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
http = requests.Session()
http.headers.clear()
http.headers.update({"User-Agent": "cyber-risk-ingestion-worker/1.0", "Accept": "*/*"})
# ----------------------------------------------------------------------------
# FETCH — ported directly from the MVP
# ----------------------------------------------------------------------------

def fetch_threat_feed():
    log.info("Fetching CISA KEV feed...")
    resp = http.get(CISA_KEV_URL, timeout=30)
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities", [])

    cutoff = datetime.now(timezone.utc).date()
    recent = []
    for v in vulns:
        try:
            added = datetime.strptime(v["dateAdded"], "%Y-%m-%d").date()
        except (KeyError, ValueError):
            continue
        if (cutoff - added).days <= LOOKBACK_DAYS:
            recent.append(v)

    log.info(f"Fetched {len(vulns)} total entries, {len(recent)} within lookback window.")
    return recent


def get_cvss_score(cve_id: str):
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        resp = http.get(NVD_CVE_URL, params={"cveId": cve_id}, headers=headers, timeout=20, verify=certifi.where())
        resp.raise_for_status()
        metrics = resp.json()["vulnerabilities"][0]["cve"]["metrics"]
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics:
                return float(metrics[key][0]["cvssData"]["baseScore"])
    except Exception as e:
        import traceback
        traceback.print_exc()
        log.warning(f"Could not fetch CVSS for {cve_id}: {e}")


def rating_from_cvss(cvss):
    if cvss is None:
        return None
    return min(10, max(1, round(cvss)))


def risk_level_from_rating(rating):
    if rating is None:
        return None
    if rating >= 9:
        return "critical"
    if rating >= 7:
        return "high"
    if rating >= 4:
        return "medium"
    return "low"


# ----------------------------------------------------------------------------
# GLOBAL CVE STORAGE (not tenant-scoped — see Database Design doc Section 2.7)
# ----------------------------------------------------------------------------

def upsert_cve_finding(vuln: dict, cvss):
    cve_id = vuln.get("cveID")
    kev_date = vuln.get("dateAdded")
    db.table("cve_findings").upsert(
        {
            "cve_id": cve_id,
            "source": "cisa_kev",
            "cvss_score": cvss,
            "kev_date_added": kev_date,
            "raw_data": vuln,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
    ).execute()
    return cve_id


# ----------------------------------------------------------------------------
# CLASSIFICATION — generalizes the MVP's Rulebook-sheet keyword matching
# ----------------------------------------------------------------------------

def match_rule(vuln: dict, rules: list[dict]):
    haystack = " ".join(
        str(vuln.get(f, "")).lower()
        for f in ("vulnerabilityName", "product", "vendorProject", "shortDescription")
    ).lower()
    for rule in sorted(rules, key=lambda r: r["priority"]):
        if rule["pattern"].lower() in haystack:
            return rule
    return None


# ----------------------------------------------------------------------------
# PER-TENANT PROCESSING
# ----------------------------------------------------------------------------

def process_tenant(tenant: dict, threats: list[dict]):
    tenant_id = tenant["id"]
    rules = db.table("classification_rules").select("*").eq("tenant_id", tenant_id).execute().data

    changes = 0
    unmatched = []

    for vuln in threats:
        rule = match_rule(vuln, rules)
        if not rule:
            unmatched.append(vuln.get("cveID"))
            continue

        cvss = get_cvss_score(vuln.get("cveID"))
        cve_id = upsert_cve_finding(vuln, cvss)
        rating = rating_from_cvss(cvss)
        risk_level = risk_level_from_rating(rating)

        existing = (
            db.table("risk_register_entries")
            .select("*")
            .eq("tenant_id", tenant_id)
            .eq("threat_vector_id", rule["threat_vector_id"])
            .eq("status", "open")
            .limit(1)
            .execute()
        )
        existing_row = existing.data[0] if existing.data else None

        # Skip only if truly nothing changed (same CVE, same CVSS) — same rule as the MVP.
        if existing_row and existing_row["cve_id"] == cve_id and existing_row["cvss_score"] == cvss:
            continue

        payload = {
            "tenant_id": tenant_id,
            "threat_vector_id": rule["threat_vector_id"],
            "cve_id": cve_id,
            "cvss_score": cvss,
            "exploitation_rating": rating,
            "risk_level": risk_level,
            "status": "open",
            "last_updated": datetime.now(timezone.utc).isoformat(),
        }

        if existing_row:
            db.table("risk_register_entries").update(payload).eq("id", existing_row["id"]).execute()
            entry_id = existing_row["id"]
            action, old_value = "update", existing_row
        else:
            inserted = db.table("risk_register_entries").insert(payload).execute()
            entry_id = inserted.data[0]["id"]
            action, old_value = "create", None

        db.table("audit_log").insert(
            {
                "tenant_id": tenant_id,
                "user_id": None,  # automated
                "entity_type": "risk_register_entry",
                "entity_id": entry_id,
                "action": action,
                "old_value": old_value,
                "new_value": payload,
            }
        ).execute()
        changes += 1

    log.info(
        f"Tenant {tenant['name']}: {changes} register update(s), "
        f"{len(unmatched)} unmatched finding(s)."
    )
    if unmatched:
        # Phase 2 (per PRD FR-15): persist these to a review queue table and
        # surface them in the UI. Phase 0 just logs them.
        log.info(f"  Unmatched CVEs: {', '.join(unmatched)}")


def main():
    threats = fetch_threat_feed()
    tenants = db.table("tenants").select("*").execute().data
    log.info(f"Processing {len(tenants)} tenant(s).")
    for tenant in tenants:
        process_tenant(tenant, threats)


if __name__ == "__main__":
    main()
