# ForensiTrack — Database Migration & Role Execution Guide

This document provides the definitive, step-by-step procedure for executing ForensiTrack's database migrations in Supabase, establishing the dedicated least-privileged `forensitrack_app` backend role, and verifying deployment readiness before connecting the React frontend.

---

## 1. Pre-Migration Checks & State Inspection

1. **Verify Database Access:**
   - Log into the Supabase Dashboard: [https://supabase.com/dashboard](https://supabase.com/dashboard)
   - Open your ForensiTrack project.
   - Open the **SQL Editor** from the left navigation.

2. **Pre-Migration Snapshot & Backup:**
   - Supabase performs automatic daily backups. Before applying migrations to an existing database with historical data, create a manual snapshot via **Project Settings → Database → Backups** or run:
     ```bash
     pg_dump -h [DB_HOST] -U postgres -d postgres -F c -b -v -f forensitrack_pre_migration.dump
     ```

3. **Inspect Existing RLS and Storage State:**
   - Run this pre-migration audit query in the Supabase SQL Editor to verify existing tables and Row Level Security status:
     ```sql
     -- Check RLS status across all ForensiTrack tables
     SELECT c.relname AS table_name, c.relrowsecurity AS rls_enabled
     FROM pg_class c
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public'
       AND c.relname IN ('evidence', 'custody_transfers', 'audit_logs', 'verification_history', 'cases', 'case_assignments', 'case_notes', 'profiles')
     ORDER BY c.relname;

     -- Check existing storage policies
     SELECT schemaname, tablename, policyname, permissive, roles, cmd
     FROM pg_policies
     WHERE schemaname = 'storage';
     ```

---

## 2. Ordered Migration Execution Sequence

Execute the migrations in the Supabase SQL Editor in the exact sequence below:

### Step 1: Execute Migration 001 — Evidence Custody Transfer & Role Provisioning
1. Open [backend/migrations/001_evidence_custody_transfer.sql](file:///c:/Users/sevthurr/ForensiTrack/backend/migrations/001_evidence_custody_transfer.sql).
2. Copy the entire file contents and paste them into the Supabase SQL Editor.
3. Click **Run** (or press `Ctrl+Enter` / `Cmd+Enter`).
4. **What this accomplishes:**
   - Creates the dedicated `forensitrack_app` role without administrative privileges (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`).
   - Deploys `guard_evidence_mutation()` defense-in-depth immutability trigger on `public.evidence` (`SECURITY DEFINER` owned by `postgres`).
   - Deploys `guard_audit_log_entry()` trigger on `public.audit_logs` (`SECURITY INVOKER`, append-only, prevents arbitrary or forged `CUSTODY_TRANSFER` audit events via direct application SQL).
   - Deploys the atomic `public.transfer_evidence_custody(...)` procedure owned by `postgres` (`SECURITY DEFINER`).
   - Grants granular, least-privileged table permissions to `forensitrack_app`:
     - `custody_transfers`: `SELECT` only (direct `INSERT`, `UPDATE`, `DELETE` are strictly revoked; rows are created exclusively by `transfer_evidence_custody`).
     - `evidence`: `SELECT`, `INSERT` only (direct `UPDATE` and `DELETE` strictly revoked).
     - `audit_logs`: `SELECT`, `INSERT` only (`UPDATE` and `DELETE` strictly blocked; `CUSTODY_TRANSFER` inserts guarded by trigger).
     - `verification_history`, `case_notes`: `SELECT`, `INSERT` only.
     - `case_assignments`: `SELECT`, `INSERT`, `DELETE` (for investigator assignment/unassignment).
     - `cases`, `profiles`: `SELECT`, `INSERT`, `UPDATE`.
   - Enables Row Level Security on all 8 tables and configures targeted PERMISSIVE RLS policies strictly `TO forensitrack_app`, ensuring backend query execution without granting `BYPASSRLS` or globally disabling RLS.
   - Revokes table access from `PUBLIC`, `anon`, and `authenticated` on ForensiTrack data tables to enforce the backend-only access model.

### Step 2: Set the Password for `forensitrack_app`
*(Executed AFTER Migration 001 creates the role; never attempt to set a password before the role exists).*

In the Supabase SQL Editor, run:
```sql
ALTER ROLE forensitrack_app WITH PASSWORD 'YOUR_NEW_SECURE_PASSWORD';
```

> [!IMPORTANT]
> - Replace `'YOUR_NEW_SECURE_PASSWORD'` with a cryptographically strong password (at least 24 characters, alphanumeric with safe punctuation).
> - Never commit passwords to Git or write them into migration files.
> - If your password contains special characters (e.g. `@`, `:`, `/`, `?`, `#`), URL-encode them when creating the connection string (see Section 3).

### Step 3: Execute Migration 002 — Private Evidence Storage Setup
1. Open [backend/migrations/002_storage_bucket_setup.sql](file:///c:/Users/sevthurr/ForensiTrack/backend/migrations/002_storage_bucket_setup.sql).
2. Copy the entire file contents and paste them into the Supabase SQL Editor.
3. Click **Run**.
4. **What this accomplishes:**
   - Provisions the private `evidence` bucket with `public = FALSE` and a 50 MB (52,428,800 bytes) file size limit.
   - Deploys an `AS RESTRICTIVE` policy on `storage.objects` ensuring `anon` and `authenticated` client roles cannot read or write to `evidence`.
   - Preserves all other storage buckets, files, and server-side `service_role` operations completely intact.

---

## 3. Database Connection Configuration & `.env` Update

### How to Obtain Exact Connection Parameters
1. In the Supabase Dashboard, click **Connect** in the top navigation (or go to **Project Settings → Database → Connection string**).
2. Note your **Host**, **Port**, **Database name**, and **Project Reference** (`[project-ref]`).
3. **Do not guess or hardcode hostnames or project references.** Use the values provided by your Supabase project.

### SQLAlchemy Connection URI Format
ForensiTrack uses SQLAlchemy with the `psycopg` (v3) driver. The correct URI scheme is:
```text
postgresql+psycopg://[USER]:[ENCODED_PASSWORD]@[HOST]:[PORT]/[DATABASE]?sslmode=require
```

### Password URL Encoding
If your database password contains special characters (such as `@`, `:`, `/`, `?`, `#`, `&`), they must be URL-encoded. You can generate the encoded password using Python:
```python
import urllib.parse
print(urllib.parse.quote_plus("YourPasswordHere!#"))
```

### Supported Connection Modes

#### Mode 1: Transaction Pooling (Port 6543) [Recommended for Render / Cloud Deployments]
Supavisor transaction pooler multiplexes short-lived transactions across a small pool of database connections, ideal for serverless or containerized web apps:
- **Host:** `[pooler-host]` (e.g. `aws-0-[region].pooler.supabase.com`)
- **Port:** `6543`
- **Database:** `postgres`
- **Username:** `forensitrack_app.[project-ref]` *(Transaction pooler requires appending the project reference to the username)*
- **URI Example:**
  ```ini
  DATABASE_URL=postgresql+psycopg://forensitrack_app.[project-ref]:[ENCODED_PASSWORD]@[pooler-host]:6543/postgres?sslmode=require
  ```

#### Mode 2: Session Pooling (Port 5432 via Supavisor)
Maintains session state across queries for each connection:
- **Host:** `[pooler-host]`
- **Port:** `5432`
- **Database:** `postgres`
- **Username:** `forensitrack_app.[project-ref]`
- **URI Example:**
  ```ini
  DATABASE_URL=postgresql+psycopg://forensitrack_app.[project-ref]:[ENCODED_PASSWORD]@[pooler-host]:5432/postgres?sslmode=require
  ```

#### Mode 3: Direct Connection (Port 5432)
Direct PostgreSQL connection without an intermediary pooler:
- **Host:** `db.[project-ref].supabase.co`
- **Port:** `5432`
- **Database:** `postgres`
- **Username:** `forensitrack_app` *(Direct connection uses the bare username without project reference)*
- **URI Example:**
  ```ini
  DATABASE_URL=postgresql+psycopg://forensitrack_app:[ENCODED_PASSWORD]@db.[project-ref].supabase.co:5432/postgres?sslmode=require
  ```

### Engine Compatibility Confirmation
The existing SQLAlchemy engine in [src/database/core.py](file:///c:/Users/sevthurr/ForensiTrack/backend/src/database/core.py) is configured as:
```python
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    connect_args={
        "connect_timeout": 10,
        "sslmode": "require"
    }
)
```
- `pool_pre_ping=True` ensures stale connections are detected and replaced before executing queries.
- `connect_args={"sslmode": "require"}` guarantees encrypted SSL/TLS transport.

### Required Backend Environment Variables
Update `backend/.env` with your project's credentials:
```ini
APP_NAME=ForensiTrack API
APP_ENV=development
DATABASE_URL=postgresql+psycopg://forensitrack_app.[project-ref]:[ENCODED_PASSWORD]@[pooler-host]:6543/postgres?sslmode=require
SUPABASE_URL=https://[project-ref].supabase.co
SUPABASE_PUBLISHABLE_KEY=sb_publishable_...
SUPABASE_SERVICE_ROLE_KEY=sb_secret_...
SUPABASE_STORAGE_BUCKET=evidence
CORS_ORIGINS=http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000
MAX_UPLOAD_SIZE_BYTES=52428800
```

---

## 4. Row Level Security & Trust Boundary

### Why Dedicated RLS Policies Are Required
- All eight ForensiTrack data tables have Row Level Security enabled (`relrowsecurity = true`).
- In PostgreSQL, table owners and superusers bypass RLS by default. However, `forensitrack_app` is a least-privileged role that does **not** own the tables and is **not** granted `BYPASSRLS`.
- When RLS is active on a table with no policies, PostgreSQL applies **default-deny**: all `SELECT` queries return zero rows, and `INSERT`/`UPDATE` operations are blocked.
- To provide effective access without compromising security, Migration 001 defines narrowly scoped PERMISSIVE policies granted strictly `TO forensitrack_app`.
- `anon` and `authenticated` roles receive **zero** policies on ForensiTrack tables, guaranteeing that direct PostgREST client queries cannot read or write data.

### Architectural Trust Boundary
1. **Client / Browser Layer:** The React frontend connects exclusively to the FastAPI backend API using bearer tokens (`Authorization: Bearer <supabase_jwt>`). It never connects directly to PostgreSQL.
2. **FastAPI Application Layer:** FastAPI acts as the trusted identity gatekeeper. It verifies Supabase Auth JWTs, checks user active status, validates role-based permissions (Administrator vs. Investigator), and enforces case assignment scoping.
3. **Database Layer (Defense-in-Depth):**
   - **DAC Table Privileges:** Prevent direct updates/deletions on evidence, custody transfers, and audit logs.
   - **Row Level Security (RLS):** Grants query access exclusively to `forensitrack_app`, denying client roles.
   - **Triggers:** `guard_evidence_mutation()` blocks evidence field tampering; `guard_audit_log_entry()` blocks audit log modifications and prevents direct forgery of `CUSTODY_TRANSFER` events.
   - **SECURITY DEFINER Procedure:** `transfer_evidence_custody` elevates privileges to execute atomic, row-locked custody transfers.

---

## 5. Post-Migration Verification Queries

Run these verification queries in the Supabase SQL Editor after applying both migrations:

```sql
-- 1. Verify forensitrack_app attributes (must NOT have admin/bypass attributes)
SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolinherit, rolcanlogin, rolbypassrls
FROM pg_roles
WHERE rolname = 'forensitrack_app';
-- Expected: rolsuper=false, rolcreaterole=false, rolcreatedb=false, rolbypassrls=false, rolcanlogin=true

-- 2. Verify table permissions for forensitrack_app
SELECT table_name, privilege_type
FROM information_schema.role_table_grants
WHERE grantee = 'forensitrack_app'
ORDER BY table_name, privilege_type;
-- Expected table grants:
-- public.custody_transfers:    SELECT
-- public.evidence:             SELECT, INSERT
-- public.audit_logs:           SELECT, INSERT
-- public.verification_history: SELECT, INSERT
-- public.case_notes:           SELECT, INSERT
-- public.case_assignments:     SELECT, INSERT, DELETE
-- public.cases:                SELECT, INSERT, UPDATE
-- public.profiles:             SELECT, INSERT, UPDATE

-- 3. Verify RLS is enabled on all 8 tables
SELECT c.relname AS table_name, c.relrowsecurity AS rls_enabled
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('evidence', 'custody_transfers', 'audit_logs', 'verification_history', 'cases', 'case_assignments', 'case_notes', 'profiles')
ORDER BY c.relname;
-- Expected: rls_enabled = true for all 8 tables

-- 4. Verify RLS policies on ForensiTrack tables
SELECT tablename, policyname, permissive, roles, cmd
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, policyname;
-- Expected: policies granted strictly TO {forensitrack_app}; NO policies for anon or authenticated

-- 5. Verify function signatures and execution security classification
SELECT proname, prosecdef, proowner::regrole
FROM pg_proc
WHERE proname IN ('guard_evidence_mutation', 'guard_audit_log_entry', 'transfer_evidence_custody');
-- Expected:
-- transfer_evidence_custody: prosecdef = true  (SECURITY DEFINER, owner = postgres)
-- guard_evidence_mutation:   prosecdef = true  (SECURITY DEFINER, owner = postgres)
-- guard_audit_log_entry:     prosecdef = false (SECURITY INVOKER, owner = postgres)

-- 6. Verify triggers are bound
SELECT tgname, relname, tgtype
FROM pg_trigger t
JOIN pg_class c ON t.tgrelid = c.oid
WHERE tgname IN ('evidence_update_guard', 'audit_log_guard');
-- Expected:
-- evidence_update_guard bound to 'evidence'
-- audit_log_guard bound to 'audit_logs'

-- 7. Verify storage bucket and restrictive policy
SELECT id, name, public, file_size_limit
FROM storage.buckets
WHERE id = 'evidence';
-- Expected: public = false, file_size_limit = 52428800

SELECT schemaname, tablename, policyname, permissive, roles, cmd, qual
FROM pg_policies
WHERE policyname = 'Enforce private evidence bucket isolation';
-- Expected: permissive = RESTRICTIVE, roles = {anon,authenticated}
```

---

## 6. Minimal Backend Startup & Connectivity Check

1. Open PowerShell / terminal in `ForensiTrack/backend`:
2. Test database connection with the restricted role:
   ```bash
   ..\.venv\Scripts\python.exe -c "
   from src.database.core import engine
   from sqlalchemy import text
   with engine.connect() as conn:
       user = conn.execute(text('SELECT current_user, current_database();')).fetchone()
       print(f'Connected as: {user[0]} to {user[1]}')
   "
   ```
   *Expected output: `Connected as: forensitrack_app to postgres`*

3. Start the FastAPI development server:
   ```bash
   ..\.venv\Scripts\python.exe -m uvicorn src.main:app --reload --port 8000
   ```
4. Access Swagger UI at `http://127.0.0.1:8000/docs` and test `GET /health` or `GET /api/cases`.

---

## 7. Safe Rollback & Non-Destructive Recovery Procedures

> [!CAUTION]
> **Data Safety Principles:**
> - **Never drop evidence immutability triggers without immediately restoring equivalent protection.**
> - **Do not switch the application to the administrative `postgres` connection as default recovery.**
> - **Existing evidence records, custody history, audit logs, and Storage objects must be preserved at all times.**
> - **Avoid destructive database resets (`DROP SCHEMA ... CASCADE`) or table recreation.**

### Scenario A: Connection or Authentication Failure
If FastAPI cannot connect after updating credentials:
1. Do not drop the role or tables.
2. Verify credentials in Supabase SQL Editor:
   ```sql
   ALTER ROLE forensitrack_app WITH PASSWORD 'NEW_STRONG_PASSWORD';
   ```
3. Check whether URL-encoding is required for special characters in the password.
4. If using transaction pooler (port 6543), verify the username format is `forensitrack_app.[project-ref]`.

### Scenario B: Table Grant or RLS Policy Correction
If a backend query fails with `permission denied for table ...` or returns empty results due to an RLS policy issue:
1. Re-apply the specific table grants or policies idempotently without dropping tables:
   ```sql
   -- Re-grant missing table privilege
   GRANT SELECT, INSERT ON TABLE public.evidence TO forensitrack_app;

   -- Re-create policy safely
   DROP POLICY IF EXISTS forensitrack_app_evidence_select_policy ON public.evidence;
   CREATE POLICY forensitrack_app_evidence_select_policy
   ON public.evidence FOR SELECT TO forensitrack_app USING (true);
   ```

### Scenario C: Procedure or Trigger Update
If procedure logic needs refinement:
1. Use `CREATE OR REPLACE FUNCTION` to update the implementation in-place.
2. Existing evidence and custody history data remain intact.
3. Immutability triggers continue running without interruption:
   ```sql
   -- Procedure can be updated in-place safely:
   CREATE OR REPLACE FUNCTION public.transfer_evidence_custody(...)
   RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER ...
   ```

### Scenario D: Storage Policy Rollback (Without Affecting Other Buckets)
If evidence storage policy needs adjustment:
```sql
-- Drops only the ForensiTrack isolation policy; leaves all other buckets and policies intact
DROP POLICY IF EXISTS "Enforce private evidence bucket isolation" ON storage.objects;
```

---

## 8. Common Errors & Troubleshooting

| Error | Cause | Resolution |
| :--- | :--- | :--- |
| `permission denied for table evidence` | Direct SQL `UPDATE` or `DELETE` attempted on `evidence`. | Expected behavior. Chain of custody transfers must be executed via `POST /api/custody/transfer`. |
| `permission denied for table custody_transfers` | Direct SQL `INSERT`, `UPDATE`, or `DELETE` attempted on `custody_transfers`. | Expected behavior. Custody records are generated exclusively by `transfer_evidence_custody(...)`. |
| `Direct insertion of CUSTODY_TRANSFER audit events is prohibited` | Direct SQL attempted to forge a custody transfer audit record in `audit_logs`. | Expected behavior. Custody transfer audit records are generated exclusively by `transfer_evidence_custody(...)`. |
| `Audit logs are strictly append-only and cannot be updated or deleted` | Direct SQL `UPDATE` or `DELETE` attempted on `audit_logs`. | Expected behavior. Audit logs are append-only. |
| Query returns `[]` or 0 rows despite data existing | RLS is active on the table but no policy matches `forensitrack_app`. | Ensure Section 6 of Migration 001 was executed to create the `forensitrack_app` policies. |
| `password authentication failed for user "forensitrack_app"` | Password has not been set, contains unescaped special characters, or `.env` mismatch. | Run `ALTER ROLE forensitrack_app WITH PASSWORD '...'` in Supabase SQL Editor and URL-encode special characters in `.env`. |
| `Tenant or user not found` on port 6543 | Transaction pooler requires project reference in username. | Change username from `forensitrack_app` to `forensitrack_app.[project-ref]`. |
| `permission denied to set role` | Running `SET ROLE` without membership. | Grant role membership to `postgres`: `GRANT forensitrack_app TO postgres;` (only needed for maintenance/testing). |
