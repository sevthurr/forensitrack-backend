# ForensiTrack — Digital Evidence Management System (Backend)

ForensiTrack is a web-based digital evidence management system backend developed with Python 3.12, FastAPI, SQLAlchemy, and Supabase. The system enables authorized forensic investigators and administrators to manage investigation cases, register digital evidence, verify cryptographic file integrity via SHA-256, maintain tamper-evident chain-of-custody records, generate ReportLab PDF reports, and query system-wide audit logs.

---

## 1. System Architecture

```text
ForensiTrack/
├── backend/
│   ├── src/
│   │   ├── auth/            # JWT validation via Supabase JWKS & RBAC dependencies
│   │   ├── users/           # User provisioning & admin account safeguards
│   │   ├── cases/           # Investigation cases, assignments & case notes
│   │   ├── evidence/        # Evidence registration, SHA-256 hashing & verification
│   │   ├── custody/         # Atomic chain-of-custody transfers & audit trails
│   │   ├── audit/           # Centralized immutable audit logs
│   │   ├── reports/         # ReportLab PDF report generation
│   │   ├── dashboard/       # Aggregated analytics for React & Recharts
│   │   ├── core/            # App settings (Pydantic Settings)
│   │   ├── database/        # SQLAlchemy engine, session & declarative base
│   │   ├── entities/        # SQLAlchemy models for the 8 core tables
│   │   ├── api.py           # Central route aggregator
│   │   └── main.py          # FastAPI application & CORS configuration
│   ├── migrations/          # Versioned SQL migration files
│   │   ├── 001_evidence_custody_transfer.sql
│   │   └── 002_storage_bucket_setup.sql
│   ├── tests/               # Automated unit & integration tests (pytest)
│   ├── MANUAL_API_TESTING.md # Swagger UI step-by-step testing procedure
│   ├── requirements.txt     # Python dependencies
│   ├── requirements-dev.txt # Development & testing dependencies
│   └── .env.example         # Environment template
├── frontend/                # React 19, Vite, Tailwind CSS application
│   ├── src/
│   │   ├── components/      # UI components & layout
│   │   ├── pages/           # Application views
│   │   ├── store/           # AppContext state management
│   │   └── lib/             # Utilities & types
│   ├── package.json
│   └── vite.config.ts
```

---

## 2. Core Security & Technical Highlights

1. **Backend SHA-256 Computation:** Cryptographic hashing is computed server-side on raw byte streams (`hashlib.sha256`) rather than trusting client-submitted values.
2. **Private File Storage:** Digital evidence is stored in a private Supabase Storage bucket (`evidence`). Files are downloaded and previewed via authenticated FastAPI endpoints.
3. **Database-Level Immutability:** Core evidence metadata, custody transfers, verification results, and audit logs are append-only.
4. **Atomic Chain of Custody:** Custody transfers use database row locking (`FOR UPDATE`) to update `evidence.current_custodian`, insert into `custody_transfers`, and create an audit log record in a single database transaction.
5. **Role-Based Scoping:**
   - **Administrators:** Global visibility and management across all cases, evidence, users, and audit logs.
   - **Investigators:** Scoped strictly to cases assigned to them; unassigned case IDs return `404 Not Found` to prevent enumeration. Custody transfers are restricted to the designated `current_custodian`.
6. **Administrator Account Safeguards:** Prevents self-deactivation, self-demotion, or removal of the last active administrator.

---

## 3. Getting Started Locally

### Prerequisites
- Python 3.12+
- Supabase Project (PostgreSQL database, Auth, and Storage)

### Setup & Launch
1. Navigate to the `backend/` directory:
   ```powershell
   cd c:\Users\sevthurr\ForensiTrack\backend
   ```
2. Activate the virtual environment:
   ```powershell
   ..\.venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   pip install -r requirements-dev.txt
   ```
4. Verify environment configuration:
   Ensure `.env` contains valid values (see `.env.example` for details):
   ```env
   APP_NAME="ForensiTrack API"
   APP_ENV="development"
   DATABASE_URL="postgresql://postgres.[project-ref]:[password]@aws-0-[region].pooler.supabase.com:6543/postgres"
   SUPABASE_URL="https://[project-ref].supabase.co"
   SUPABASE_PUBLISHABLE_KEY="eyJhbGciOi..."
   SUPABASE_SERVICE_ROLE_KEY="eyJhbGciOi..."
   SUPABASE_STORAGE_BUCKET="evidence"
   CORS_ORIGINS="http://localhost:5173,http://localhost:3000"
   ```
5. Start the FastAPI development server:
   ```powershell
   python -m uvicorn src.main:app --reload --port 8000
   ```
6. Open Swagger UI documentation in your browser:
   [http://localhost:8000/docs](http://localhost:8000/docs)

---

## 4. Automated Testing

Executable tests cover all modules using `pytest` and an isolated in-memory test database:

```powershell
python -m pytest tests -v
```

Test coverage includes:
- JWT validation, expired tokens, missing profiles, and inactive accounts.
- Administrator and Investigator role-based authorization.
- Case creation, updates, and assignment scoping.
- Evidence registration, chunked SHA-256 calculation, downloads, and previews.
- Evidence verification methods (stored file vs uploaded file).
- Chain-of-custody transfer atomicity, row locks, and role checks.
- User provisioning, status changes, and administrator safeguards.
- System-wide audit logging and administrator filtering.
- ReportLab PDF generation and dashboard analytics.

---

## 5. Deployment Preparation for Render

To deploy the ForensiTrack backend on Render as a Web Service:

1. **Repository Root:** Point to repository root, and set the **Root Directory** setting to `backend`.
2. **Environment:** `Python 3`
3. **Build Command:**
   ```bash
   pip install -r requirements.txt
   ```
4. **Start Command:**
   ```bash
   uvicorn src.main:app --host 0.0.0.0 --port $PORT
   ```
5. **Environment Variables on Render:**
   - `DATABASE_URL` (Supabase Connection Pooler string with `sslmode=require`)
   - `SUPABASE_URL`
   - `SUPABASE_PUBLISHABLE_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SUPABASE_STORAGE_BUCKET` (`evidence`)
   - `CORS_ORIGINS` (Production frontend Vercel URL, e.g. `https://forensitrack.vercel.app`)

---

## 6. Manual Testing Guide

For complete, step-by-step instructions on manually executing and verifying all 30 endpoints in Swagger UI, refer to:
[MANUAL_API_TESTING.md](file:///c:/Users/sevthurr/ForensiTrack/backend/MANUAL_API_TESTING.md)
