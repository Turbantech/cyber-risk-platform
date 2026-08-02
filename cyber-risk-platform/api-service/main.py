"""
API Service — Enterprise Cyber Risk Orchestration Platform (Phase 0)

This is the only thing the frontend talks to. The Ingestion Worker writes to
the database directly with a service-role connection and never comes through
here (see architecture doc, Section 2.1/2.2).
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from auth import CurrentUser, get_current_user, require_role
from config import CORS_ORIGINS

app = FastAPI(title="Cyber Risk Orchestration API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def envelope(data=None, error=None, meta=None):
    return {"data": data, "error": error, "meta": meta}


@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


@app.get("/api/v1/tenants/me")
def get_my_tenant(user: CurrentUser = Depends(get_current_user)):
    """Sprint 0 walking-skeleton endpoint: proves API -> Supabase -> RLS works."""
    result = user.db.table("tenants").select("*").eq("id", user.tenant_id).single().execute()
    if not result.data:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Tenant not found"})
    return envelope(data=result.data)


@app.get("/api/v1/risk-register")
def list_risk_register(
    status: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    domain_id: Optional[str] = Query(default=None),
    threat_vector_id: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: CurrentUser = Depends(get_current_user),
):
    query = user.db.table("risk_register_entries").select("*", count="exact")
    if status:
        query = query.eq("status", status)
    if risk_level:
        query = query.eq("risk_level", risk_level)
    if threat_vector_id:
        query = query.eq("threat_vector_id", threat_vector_id)

    start = (page - 1) * page_size
    end = start + page_size - 1
    result = query.range(start, end).execute()

    return envelope(
        data=result.data,
        meta={"page": page, "page_size": page_size, "total": result.count},
    )


@app.get("/api/v1/risk-register/{entry_id}")
def get_risk_register_entry(entry_id: str, user: CurrentUser = Depends(get_current_user)):
    result = (
        user.db.table("risk_register_entries").select("*").eq("id", entry_id).single().execute()
    )
    if not result.data:
        # Deliberately 404, not 403, whether the row doesn't exist or belongs
        # to another tenant — never confirm cross-tenant existence.
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Entry not found"})
    return envelope(data=result.data)


class RiskRegisterOverride(BaseModel):
    status: Optional[str] = None
    owner_user_id: Optional[str] = None
    note: Optional[str] = None


@app.patch("/api/v1/risk-register/{entry_id}")
def override_risk_register_entry(
    entry_id: str,
    body: RiskRegisterOverride,
    user: CurrentUser = Depends(require_role("tenant_admin", "risk_manager", "analyst")),
):
    existing = (
        user.db.table("risk_register_entries").select("*").eq("id", entry_id).single().execute()
    )
    if not existing.data:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Entry not found"})

    updates = {k: v for k, v in body.model_dump(exclude={"note"}).items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail={"code": "VALIDATION_ERROR", "message": "No fields to update"})
    updates["last_updated"] = datetime.now(timezone.utc).isoformat()

    updated = (
        user.db.table("risk_register_entries").update(updates).eq("id", entry_id).execute()
    )

    # Audit trail write — mirrors the request-lifecycle diagram exactly.
    user.db.table("audit_log").insert(
        {
            "tenant_id": user.tenant_id,
            "user_id": user.user_id,
            "entity_type": "risk_register_entry",
            "entity_id": entry_id,
            "action": "update",
            "old_value": existing.data,
            "new_value": updates,
        }
    ).execute()

    return envelope(data=updated.data[0] if updated.data else None)


@app.get("/api/v1/risk-register/{entry_id}/history")
def get_risk_register_history(entry_id: str, user: CurrentUser = Depends(get_current_user)):
    result = (
        user.db.table("audit_log")
        .select("*")
        .eq("entity_type", "risk_register_entry")
        .eq("entity_id", entry_id)
        .order("created_at", desc=True)
        .execute()
    )
    return envelope(data=result.data)
