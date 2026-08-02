-- ============================================================================
-- Enterprise Cyber Risk Orchestration Platform — Phase 0 Schema
-- Run this in the Supabase SQL Editor on a fresh project.
--
-- Implementation note vs. the Database Design doc: rather than relying on
-- custom JWT claims (which requires configuring a Supabase Auth Hook), this
-- schema derives tenant_id and role via a lookup against public.users keyed
-- by auth.uid(). Same guarantee (tenant isolation enforced at the DB layer,
-- independent of application code), simpler to stand up for Phase 0.
-- ============================================================================

create extension if not exists "uuid-ossp";

-- ----------------------------------------------------------------------------
-- Core tables
-- ----------------------------------------------------------------------------

create table tenants (
  id uuid primary key default uuid_generate_v4(),
  name text not null,
  region text not null default 'us',
  plan text not null default 'starter',
  created_at timestamptz not null default now()
);

create table users (
  id uuid primary key references auth.users(id) on delete cascade,
  tenant_id uuid not null references tenants(id) on delete cascade,
  email text not null,
  role text not null check (role in ('tenant_admin','risk_manager','analyst','remediation_owner','auditor')),
  created_at timestamptz not null default now()
);
create index idx_users_tenant on users(tenant_id);

create table domains (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  name text not null,
  created_at timestamptz not null default now()
);
create index idx_domains_tenant on domains(tenant_id);

create table threat_vectors (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  domain_id uuid not null references domains(id) on delete cascade,
  name text not null,
  owner_user_id uuid references users(id),
  created_at timestamptz not null default now()
);
create index idx_threat_vectors_tenant on threat_vectors(tenant_id);
create index idx_threat_vectors_domain on threat_vectors(domain_id);

create table assets (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  name text not null,
  criticality_tier text not null check (criticality_tier in ('low','medium','high','critical')),
  threat_vector_id uuid references threat_vectors(id),
  owner_user_id uuid references users(id),
  source text not null default 'manual' check (source in ('manual','csv_import','cmdb_sync')),
  created_at timestamptz not null default now()
);
create index idx_assets_tenant on assets(tenant_id);

create table classification_rules (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  rule_type text not null default 'keyword',
  pattern text not null,
  domain_id uuid not null references domains(id),
  threat_vector_id uuid not null references threat_vectors(id),
  priority int not null default 100,
  created_at timestamptz not null default now()
);
create index idx_rules_tenant on classification_rules(tenant_id);

-- Global table — NOT tenant-scoped. Same CVE means the same thing to every tenant.
create table cve_findings (
  cve_id text primary key,
  source text not null,
  cvss_score numeric,
  kev_date_added date,
  raw_data jsonb,
  fetched_at timestamptz not null default now()
);

create table risk_register_entries (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  threat_vector_id uuid not null references threat_vectors(id),
  asset_id uuid references assets(id),
  cve_id text references cve_findings(cve_id),
  cvss_score numeric,
  exploitation_rating int check (exploitation_rating between 1 and 10),
  risk_level text check (risk_level in ('critical','high','medium','low')),
  status text not null default 'open' check (status in ('open','mitigated','accepted','false_positive')),
  owner_user_id uuid references users(id),
  last_updated timestamptz not null default now(),
  created_at timestamptz not null default now()
);
create index idx_register_tenant on risk_register_entries(tenant_id);
create index idx_register_status on risk_register_entries(status);

create table tickets (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  risk_register_entry_id uuid not null references risk_register_entries(id) on delete cascade,
  integration_type text not null default 'jira',
  external_ticket_id text,
  external_url text,
  status text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index idx_tickets_tenant on tickets(tenant_id);

create table audit_log (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  user_id uuid references users(id),  -- null = automated system action
  entity_type text not null,
  entity_id uuid not null,
  action text not null check (action in ('create','update','delete')),
  old_value jsonb,
  new_value jsonb,
  created_at timestamptz not null default now()
);
create index idx_audit_tenant on audit_log(tenant_id);
create index idx_audit_entity on audit_log(entity_type, entity_id);

create table integration_configs (
  id uuid primary key default uuid_generate_v4(),
  tenant_id uuid not null references tenants(id) on delete cascade,
  integration_type text not null check (integration_type in ('jira','servicenow','email','openai')),
  config jsonb not null default '{}'::jsonb,
  is_enabled boolean not null default false,
  created_at timestamptz not null default now()
);
create index idx_integrations_tenant on integration_configs(tenant_id);

-- ----------------------------------------------------------------------------
-- Helper functions used by RLS policies
-- ----------------------------------------------------------------------------

create or replace function auth_tenant_id() returns uuid
language sql stable
as $$
  select tenant_id from public.users where id = auth.uid()
$$;

create or replace function auth_role() returns text
language sql stable
as $$
  select role from public.users where id = auth.uid()
$$;

-- ----------------------------------------------------------------------------
-- Row Level Security — same pattern applied to every tenant-scoped table
-- ----------------------------------------------------------------------------

alter table users enable row level security;
create policy tenant_isolation_select on users for select using (tenant_id = auth_tenant_id());
create policy tenant_isolation_update on users for update using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table domains enable row level security;
create policy tenant_isolation_all on domains for all using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table threat_vectors enable row level security;
create policy tenant_isolation_all on threat_vectors for all using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table assets enable row level security;
create policy tenant_isolation_all on assets for all using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table classification_rules enable row level security;
create policy tenant_isolation_all on classification_rules for all using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table risk_register_entries enable row level security;
create policy tenant_isolation_select on risk_register_entries for select using (tenant_id = auth_tenant_id());
create policy tenant_isolation_insert on risk_register_entries for insert with check (tenant_id = auth_tenant_id());
create policy tenant_isolation_update on risk_register_entries for update using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table tickets enable row level security;
create policy tenant_isolation_all on tickets for all using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table audit_log enable row level security;
create policy tenant_isolation_select on audit_log for select using (tenant_id = auth_tenant_id());
create policy tenant_isolation_insert on audit_log for insert with check (tenant_id = auth_tenant_id());
-- Deliberately no update/delete policy: audit_log is append-only.

alter table integration_configs enable row level security;
create policy tenant_isolation_all on integration_configs for all using (tenant_id = auth_tenant_id()) with check (tenant_id = auth_tenant_id());

alter table tenants enable row level security;
create policy own_tenant_select on tenants for select using (id = auth_tenant_id());

-- cve_findings: global, read-only to authenticated users, written only by the
-- ingestion worker's service-role connection (which bypasses RLS entirely).
alter table cve_findings enable row level security;
create policy authenticated_read on cve_findings for select using (auth.role() = 'authenticated');

-- ----------------------------------------------------------------------------
-- Seed data for local/demo testing
-- ----------------------------------------------------------------------------

insert into tenants (id, name, region, plan) values
  ('11111111-1111-1111-1111-111111111111', 'Acme Corp (Demo)', 'us', 'enterprise');

insert into domains (id, tenant_id, name) values
  ('22222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'Network Security'),
  ('33333333-3333-3333-3333-333333333333', '11111111-1111-1111-1111-111111111111', 'Application Security');

insert into threat_vectors (id, tenant_id, domain_id, name) values
  ('44444444-4444-4444-4444-444444444444', '11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222', 'Unpatched public-facing servers'),
  ('55555555-5555-5555-5555-555555555555', '11111111-1111-1111-1111-111111111111', '33333333-3333-3333-3333-333333333333', 'Vulnerable web application frameworks');

insert into classification_rules (tenant_id, pattern, domain_id, threat_vector_id) values
  ('11111111-1111-1111-1111-111111111111', 'vpn', '22222222-2222-2222-2222-222222222222', '44444444-4444-4444-4444-444444444444'),
  ('11111111-1111-1111-1111-111111111111', 'apache', '33333333-3333-3333-3333-333333333333', '55555555-5555-5555-5555-555555555555');

-- Note: `users` rows are created after a real Supabase Auth signup (the id must
-- match auth.users.id), so no user seed rows here — see README.md Step 4.
