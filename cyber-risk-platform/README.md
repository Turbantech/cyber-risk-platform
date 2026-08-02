# RiskOrchestrator — Phase 0 Investor Demo

This is Sprint 0 + a working slice of Sprint 1/2/3 (per the Sprint Plan doc):
a real, deployable, three-service application — Ingestion Worker, API Service,
Frontend — sharing one Postgres database with tenant isolation enforced at
two layers. Everything here was built and locally smoke-tested; the parts I
couldn't test from my sandbox (the live CISA KEV/NVD network calls, and the
actual free-tier deployments) are called out explicitly below so you know
exactly what to verify once it's live.

## What's real vs. what's next

**Built and tested:**
- Full database schema with row-level security (`db/schema.sql`) — apply this as-is.
- API Service: FastAPI app with JWT auth, tenant-scoped Supabase client, risk register endpoints, manual override with audit logging. Imports cleanly, routes verified.
- Ingestion Worker: ported from your original MVP script, now writing into the multi-tenant schema instead of an Excel file. Imports cleanly.
- Frontend: React + Tailwind, login (email/password + Google OAuth) and a dashboard with a live risk register table. Builds cleanly (`npm run build` succeeded).

**Not yet done (next sprints, per the Sprint Plan):**
- Taxonomy/asset/rules admin screens (Sprint 3 continuation).
- Jira ticketing integration (Sprint 4).
- Dashboard trend chart, email notifications (Sprint 4).
- AI-assist feature using your $8 OpenAI credit (Sprint 5).
- I could not test the live CISA KEV/NVD fetch or any actual deployment from my environment — my sandbox's network access doesn't reach cisa.gov, nist.gov, supabase.com, vercel.com, or render.com. Everything below is your next step.

## Setup — do this in order

### 1. Supabase (database + auth)
1. Create a free project at supabase.com.
2. In the SQL Editor, run the entire contents of `db/schema.sql`.
3. Under Authentication → Providers, enable **Email** and **Google** (Google requires a few minutes setting up an OAuth client in Google Cloud Console — Supabase's docs walk through this).
4. Note down, from Project Settings → API: your Project URL, `anon` public key, `service_role` key, and JWT Secret.
5. Create your own login: Authentication → Users → Add User (use your own email). Then, in the SQL Editor, insert a matching row into `public.users` linking that auth user to the demo tenant:
   ```sql
   insert into public.users (id, tenant_id, email, role)
   values ('<the-auth-user-id-from-step-5>', '11111111-1111-1111-1111-111111111111', 'you@example.com', 'tenant_admin');
   ```

### 2. API Service (Render or Fly.io)
1. Push this repo to GitHub.
2. On Render (or Fly.io), create a new free-tier web service pointed at `api-service/` (the `render.yaml` here is a starting point for Render specifically).
3. Set the four environment variables from `.env.example` using the values from Supabase step 4.
4. Once deployed, confirm `GET https://your-api.onrender.com/health` returns `{"status": "ok"}`.

### 3. Ingestion Worker (GitHub Actions — no separate hosting needed)
1. In your GitHub repo's Settings → Secrets → Actions, add `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and optionally `NVD_API_KEY` (get a free one at nvd.nist.gov if you hit rate limits without it).
2. The workflow in `.github/workflows/ingestion-schedule.yml` runs hourly automatically. You can also trigger it manually from the Actions tab (`workflow_dispatch`) — useful right before a demo so the data is fresh.

### 4. Frontend (Vercel)
1. Import this repo into Vercel, set the root directory to `frontend/`.
2. Set the three environment variables from `frontend/.env.example` (Supabase URL/anon key from step 4, API base URL from step 2).
3. Deploy. Log in with the account you created in Supabase step 5.

## Verifying Sprint 0's Definition of Done
- [ ] Open the deployed frontend URL, log in.
- [ ] See the tenant name ("Acme Corp (Demo)") in the header — proves frontend → API → Supabase → RLS all work.
- [ ] Manually trigger the ingestion workflow once, then refresh the dashboard — you should see real, current CISA KEV findings appear in the table, color-coded by risk level.

If all three of those work, Sprint 0 (and a good chunk of Sprint 1-3) is genuinely done — not just written, but demonstrated end to end.
