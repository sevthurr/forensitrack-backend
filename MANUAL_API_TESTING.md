# ForensiTrack Backend — Comprehensive Manual API Testing Guide (Swagger UI)

This guide provides a complete, step-by-step manual verification procedure for testing all ForensiTrack backend endpoints via FastAPI Swagger UI (`http://localhost:8000/docs`).

---

## 1. Prerequisites and Swagger Authorization

### Step 1.1: Start the Backend Server

Ensure your virtual environment is active and launch the FastAPI server:

```powershell
cd c:\Users\sevthurr\ForensiTrack\backend
..\.venv\Scripts\Activate.ps1
python -m uvicorn src.main:app --reload --port 8000
```

Open your browser to:
[http://localhost:8000/docs](http://localhost:8000/docs)

---

### Step 1.2: Obtain Supabase Access Tokens

To test role-based access control, you will need two tokens:
1. **Administrator Token** (for user with `role: "administrator"`)
2. **Investigator Token** (for user with `role: "investigator"`)

#### Method A: Using `test_login.py`
In a separate terminal window:
```powershell
python test_login.py
```
- Enter the Administrator email and password.
- Copy the returned `access_token`.

#### Method B: Supabase Auth REST Endpoint (cURL or Postman)
```bash
curl -X POST 'https://<your-supabase-project>.supabase.co/auth/v1/token?grant_type=password' \
  -H 'apikey: <YOUR_SUPABASE_PUBLISHABLE_KEY>' \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "admin@forensitrack.com",
    "password": "<your-admin-password>"
  }'
```

#### Authorizing in Swagger UI
1. Click the green **Authorize** button at the top right of `/docs`.
2. In the `HTTPBearer (http, Bearer)` field, paste the `access_token` (do not add the word `Bearer`, Swagger adds it automatically).
3. Click **Authorize**, then **Close**.

---

## 2. Test Execution Sequence

Follow this sequence to test end-to-end functionality using realistic case-study data.

---

### Section 1: Authentication & Identity Endpoints

#### Test 1.1: Verify Current User Profile
- **Endpoint:** `GET /api/auth/me`
- **Required Role:** Any active authenticated user (`administrator` or `investigator`)
- **Headers:** `Authorization: Bearer <ADMIN_TOKEN>`
- **Expected Success Status:** `200 OK`
- **Expected Response:**
```json
{
  "id": "fd29344e-384b-4f66-ad1d-a7cddf26eaac",
  "full_name": "System Administrator",
  "role": "administrator",
  "is_active": true,
  "created_at": "2026-10-20T12:00:00",
  "updated_at": "2026-10-20T12:00:00"
}
```
- **Database Effect:** Read-only lookup from `profiles`.
- **Negative Test Case:** Send request without `Authorization` header or with expired token.
  - **Expected Status:** `401 Unauthorized`
  - **Expected Detail:** `{"detail": "Invalid or expired authentication token"}`

#### Test 1.2: Administrator Role Check
- **Endpoint:** `GET /api/auth/admin-check`
- **Required Role:** `administrator`
- **Expected Status (Admin):** `200 OK` (`{"message": "Administrator access granted", "role": "administrator"}`)
- **Negative Test Case (Investigator Token):**
  - **Expected Status:** `403 Forbidden`
  - **Expected Detail:** `{"detail": "Administrator access required"}`

#### Test 1.3: Investigator Role Check
- **Endpoint:** `GET /api/auth/investigator-check`
- **Required Role:** `investigator`
- **Expected Status (Investigator):** `200 OK` (`{"message": "Investigator access granted", "role": "investigator"}`)
- **Negative Test Case (Admin Token):**
  - **Expected Status:** `403 Forbidden`
  - **Expected Detail:** `{"detail": "Investigator access required"}`

---

### Section 2: User Management (Admin Only)

#### Test 2.1: Create Investigator Account
- **Endpoint:** `POST /api/users`
- **Required Role:** `administrator`
- **Request Body:**
```json
{
  "email": "detective.miller@forensitrack.com",
  "password": "ForensicPass2026!",
  "full_name": "Detective John Miller",
  "role": "investigator"
}
```
- **Expected Success Status:** `201 Created`
- **Expected Response Structure:**
```json
{
  "id": "e3a89047-9252-4469-8e7c-87b6e9262f83",
  "full_name": "Detective John Miller",
  "role": "investigator",
  "is_active": true,
  "created_at": "2026-10-21T01:30:00",
  "updated_at": "2026-10-21T01:30:00"
}
```
- **Expected Database Changes:**
  - Creates Auth user in Supabase Auth.
  - Inserts row in `public.profiles`.
  - Inserts `USER_CREATED` record in `public.audit_logs`.
- **Negative Test Cases:**
  1. Duplicate email -> `409 Conflict`.
  2. Investigator attempts request -> `403 Forbidden`.
  3. Password shorter than 8 chars -> `422 Unprocessable Entity`.

#### Test 2.2: List Users
- **Endpoint:** `GET /api/users`
- **Required Role:** `administrator`
- **Parameters:** `role=investigator`, `skip=0`, `limit=50`
- **Expected Status:** `200 OK`
- **Expected Response:** `{"total": 1, "items": [...]}`

#### Test 2.3: Modify User Role and Status
- **Endpoint:** `PATCH /api/users/{user_id}/status`
- **Required Role:** `administrator`
- **Request Body:** `{"is_active": false}`
- **Safeguard Negative Test:**
  - Try deactivating your own admin account:
  - **Expected Status:** `400 Bad Request`
  - **Detail:** `"Administrators cannot deactivate their own account"`

---

### Section 3: Case Management

#### Test 3.1: Create Investigation Case
- **Endpoint:** `POST /api/cases`
- **Required Role:** `administrator`
- **Request Body:**
```json
{
  "case_number": "FT-2026-101",
  "title": "Insider Threat and Data Exfiltration",
  "description": "Suspected exfiltration of classified forensic datasets via USB drive."
}
```
- **Expected Success Status:** `201 Created`
- **Expected Response:**
```json
{
  "id": "76918d2f-4122-4809-9134-8c88be2383c2",
  "case_number": "FT-2026-101",
  "title": "Insider Threat and Data Exfiltration",
  "description": "Suspected exfiltration of classified forensic datasets via USB drive.",
  "status": "open",
  "created_by": "fd29344e-384b-4f66-ad1d-a7cddf26eaac",
  "created_at": "2026-10-21T01:35:00",
  "updated_at": "2026-10-21T01:35:00"
}
```
- **Database Effect:** Row inserted in `cases`, audit log entry inserted in `audit_logs`.
- **Negative Test:** Post same `case_number` again -> `409 Conflict`.

#### Test 3.2: Assign Investigator to Case
- **Endpoint:** `POST /api/cases/{case_id}/assignments`
- **Required Role:** `administrator`
- **Path Parameter:** `case_id` from Test 3.1
- **Request Body:**
```json
{
  "investigator_id": "<DETECTIVE_MILLER_USER_ID>"
}
```
- **Expected Status:** `201 Created`
- **Database Effect:** Record created in `case_assignments`, audit log `INVESTIGATOR_ASSIGNED`.
- **Negative Test:** Assign same investigator again -> `409 Conflict` ("Investigator is already assigned to this case").

#### Test 3.3: Scoped Case Listing
- **Endpoint:** `GET /api/cases`
  - When logged in as **Administrator**: Returns all cases.
  - When logged in as **Investigator**: Returns ONLY cases assigned to Detective Miller (`FT-2026-101`). Unassigned cases are completely omitted.

#### Test 3.4: Case Details
- **Endpoint:** `GET /api/cases/{case_id}`
- **Expected Status:** `200 OK` (includes `assigned_investigators` list).
- **Negative Test:** Unassigned investigator accesses case ID -> `404 Not Found` (case existence is not leaked).

#### Test 3.5: Update Case Status
- **Endpoint:** `PATCH /api/cases/{case_id}/status`
- **Required Role:** `administrator`
- **Request Body:** `{"status": "in_progress"}`
- **Expected Status:** `200 OK`

---

### Section 4: Case Notes

#### Test 4.1: Add Case Note
- **Endpoint:** `POST /api/cases/{case_id}/notes`
- **Required Role:** `administrator` or assigned `investigator`
- **Request Body:**
```json
{
  "content": "Workstation drive seized from office cubicle 4B. Anti-static bag sealed."
}
```
- **Expected Status:** `201 Created`
- **Database Effect:** Append-only record inserted into `case_notes`, audit event `CASE_NOTE_ADDED`.

#### Test 4.2: List Case Notes
- **Endpoint:** `GET /api/cases/{case_id}/notes`
- **Expected Status:** `200 OK` (returns chronological notes with author names).

---

### Section 5: Digital Evidence Management

#### Test 5.1: Register Evidence (Multipart Upload)
- **Endpoint:** `POST /api/evidence`
- **Required Role:** `administrator` or assigned `investigator`
- **Form Data Parameters:**
  - `case_id`: `<CASE_ID>`
  - `evidence_number`: `EV-2026-001`
  - `source_description`: `Seized Samsung 1TB Portable SSD`
  - `collected_by`: `<DETECTIVE_MILLER_USER_ID>`
  - `collected_at`: `2026-10-21T01:00:00Z`
  - `file`: Choose a real test file from your disk (e.g. `evidence.dd` or `document.pdf`)
- **Expected Success Status:** `201 Created`
- **Expected Response Structure:**
```json
{
  "id": "bfd609c2-ca15-4683-93bb-e9f0d381ea6c",
  "evidence_number": "EV-2026-001",
  "case_id": "76918d2f-4122-4809-9134-8c88be2383c2",
  "original_filename": "document.pdf",
  "file_type": "application/pdf",
  "file_size": 142850,
  "storage_path": "cases/76918d2f-4122-4809-9134-8c88be2383c2/bfd609c2-ca15-4683-93bb-e9f0d381ea6c_document.pdf",
  "sha256_hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
  "source_description": "Seized Samsung 1TB Portable SSD",
  "collected_by": "e3a89047-9252-4469-8e7c-87b6e9262f83",
  "collected_by_name": "Detective John Miller",
  "current_custodian": "e3a89047-9252-4469-8e7c-87b6e9262f83",
  "current_custodian_name": "Detective John Miller",
  "created_at": "2026-10-21T01:40:00"
}
```
- **Database Effect:**
  - Uploaded to private storage bucket `evidence`.
  - Record inserted in `public.evidence` with registered SHA-256 hash.
  - Audit event `EVIDENCE_REGISTERED`.

#### Test 5.2: Download Original Evidence
- **Endpoint:** `GET /api/evidence/{evidence_id}/download`
- **Expected Status:** `200 OK`
- **Headers Verified:**
  - `Content-Disposition: attachment; filename="document.pdf"`
  - `X-SHA256-Checksum: <HASH>`
- **Expected Behavior:** Browser downloads the exact binary file.

#### Test 5.3: Preview Evidence (Inline)
- **Endpoint:** `GET /api/evidence/{evidence_id}/preview`
- **Expected Status:** `200 OK`
- **Headers Verified:**
  - `Content-Disposition: inline; filename="document.pdf"`
  - `Content-Type: application/pdf` (or `image/png`, `text/plain`, etc.)

#### Test 5.4: Retrieve Registered Cryptographic Hash
- **Endpoint:** `GET /api/evidence/{evidence_id}/hash`
- **Expected Status:** `200 OK`
- **Response:**
```json
{
  "evidence_id": "bfd609c2-ca15-4683-93bb-e9f0d381ea6c",
  "evidence_number": "EV-2026-001",
  "original_filename": "document.pdf",
  "sha256_hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
}
```

---

### Section 6: Evidence Integrity Verification

#### Test 6.1: Verification Method A (Stored File)
- **Endpoint:** `POST /api/evidence/{evidence_id}/verify-stored`
- **Description:** Server retrieves the file from private Supabase Storage, hashes all bytes chunk-by-chunk, compares to `registered_hash`, and logs the verification.
- **Expected Status:** `200 OK`
- **Expected Response:**
```json
{
  "id": "5fa237c1-ea10-4781-80a2-23c2a6f87900",
  "evidence_id": "bfd609c2-ca15-4683-93bb-e9f0d381ea6c",
  "verification_method": "stored_file",
  "registered_hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
  "computed_hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
  "is_match": true,
  "match_result": "MATCH",
  "verified_by": "fd29344e-384b-4f66-ad1d-a7cddf26eaac",
  "verified_by_name": "System Administrator",
  "verified_at": "2026-10-21T01:45:00"
}
```
- **Database Effect:** Record inserted in `verification_history`, audit event `EVIDENCE_VERIFIED_STORED`.

#### Test 6.2: Verification Method B (Uploaded Comparison File)
- **Endpoint:** `POST /api/evidence/{evidence_id}/verify-upload`
- **Multipart Form:** Upload comparison file.
- **Positive Case:** Upload the exact same file -> `match_result: "MATCH"`.
- **Negative Case:** Upload a modified or different file -> `match_result: "MISMATCH"`, `is_match: false`.

#### Test 6.3: View Evidence Verification History
- **Endpoint:** `GET /api/evidence/{evidence_id}/verification-history`
- **Expected Status:** `200 OK` (returns list of all verifications performed on this evidence item).

---

### Section 7: Chain of Custody Transfers

#### Test 7.1: Execute Custody Transfer
- **Endpoint:** `POST /api/custody/transfer`
- **Authorization Rule:**
  - Administrators can transfer evidence.
  - Investigators can ONLY transfer evidence if they are the designated `current_custodian`.
- **Request Body:**
```json
{
  "evidence_id": "bfd609c2-ca15-4683-93bb-e9f0d381ea6c",
  "to_custodian": "<NEW_CUSTODIAN_USER_ID>",
  "transfer_reason": "Transferred to Forensics Lab specialist for memory extraction."
}
```
- **Expected Success Status:** `201 Created`
- **Expected Response:**
```json
{
  "id": "c1387d55-6187-4309-8b82-6eb452b467aa",
  "evidence_id": "bfd609c2-ca15-4683-93bb-e9f0d381ea6c",
  "evidence_number": "EV-2026-001",
  "from_custodian": "e3a89047-9252-4469-8e7c-87b6e9262f83",
  "from_custodian_name": "Detective John Miller",
  "to_custodian": "fd29344e-384b-4f66-ad1d-a7cddf26eaac",
  "to_custodian_name": "System Administrator",
  "transfer_reason": "Transferred to Forensics Lab specialist for memory extraction.",
  "transferred_by": "e3a89047-9252-4469-8e7c-87b6e9262f83",
  "transferred_by_name": "Detective John Miller",
  "transferred_at": "2026-10-21T01:50:00"
}
```
- **Expected Database Changes:**
  - `evidence.current_custodian` updated to new custodian.
  - Row inserted in `public.custody_transfers`.
  - Immutable audit event `CUSTODY_TRANSFER` logged.
  - File path, original metadata, and registered SHA-256 hash remain strictly unchanged.
- **Negative Test Cases:**
  1. Transfer to same custodian (`to_custodian == from_custodian`) -> `400 Bad Request`.
  2. Investigator attempts to transfer evidence when they are NOT the current custodian -> `403 Forbidden`.
  3. Transfer to inactive user profile -> `400 Bad Request`.

#### Test 7.2: Retrieve Custody History by Evidence Item
- **Endpoint:** `GET /api/custody/evidence/{evidence_id}`
- **Expected Status:** `200 OK`

#### Test 7.3: Retrieve Custody History by Case
- **Endpoint:** `GET /api/custody/cases/{case_id}`
- **Expected Status:** `200 OK`

---

### Section 8: Audit Logs (Administrator Only)

#### Test 8.1: View System Audit Trail
- **Endpoint:** `GET /api/audit`
- **Required Role:** `administrator`
- **Query Parameters (Optional):**
  - `action`: `EVIDENCE_REGISTERED` or `CUSTODY_TRANSFER`
  - `entity_type`: `EVIDENCE` or `CASE`
  - `skip`: 0
  - `limit`: 50
- **Expected Status:** `200 OK`
- **Expected Response:**
```json
{
  "total": 6,
  "items": [
    {
      "id": "a90b41c3-6523-4411-9a72-8f19da521401",
      "actor_id": "fd29344e-384b-4f66-ad1d-a7cddf26eaac",
      "actor_name": "System Administrator",
      "action": "CUSTODY_TRANSFER",
      "entity_type": "EVIDENCE",
      "entity_id": "bfd609c2-ca15-4683-93bb-e9f0d381ea6c",
      "details": {
        "reason": "Transferred to Forensics Lab specialist for memory extraction.",
        "from_custodian": "e3a89047-9252-4469-8e7c-87b6e9262f83",
        "to_custodian": "fd29344e-384b-4f66-ad1d-a7cddf26eaac"
      },
      "created_at": "2026-10-21T01:50:00"
    }
  ]
}
```
- **Negative Test Case (Investigator Token):**
  - **Expected Status:** `403 Forbidden` ("Administrator access required").

---

### Section 9: Dashboard Analytics

#### Test 9.1: Retrieve Dashboard Metrics
- **Endpoint:** `GET /api/dashboard/stats`
- **Expected Status:** `200 OK`
- **Expected Response Structure:**
```json
{
  "total_cases": 2,
  "open_cases": 1,
  "in_progress_cases": 1,
  "closed_cases": 0,
  "total_evidence": 1,
  "cases_by_status": [
    {"status": "open", "count": 1},
    {"status": "in_progress", "count": 1},
    {"status": "closed", "count": 0}
  ],
  "evidence_by_type": [
    {"file_type": "application/pdf", "count": 1}
  ],
  "recent_activity": [
    {
      "id": "a90b41c3-6523-4411-9a72-8f19da521401",
      "action": "CUSTODY_TRANSFER",
      "entity_type": "EVIDENCE",
      "actor_name": "Detective John Miller",
      "created_at": "2026-10-21T01:50:00",
      "details": {}
    }
  ]
}
```
- **Scoping Behavior:**
  - Administrators receive system-wide counts.
  - Investigators receive counts strictly for cases assigned to them.

---

### Section 10: PDF Reports Generation

#### Test 10.1: Generate Comprehensive Case Report PDF
- **Endpoint:** `GET /api/reports/cases/{case_id}/pdf`
- **Required Role:** `administrator` or assigned `investigator`
- **Expected Status:** `200 OK`
- **Headers Verified:**
  - `Content-Type: application/pdf`
  - `Content-Disposition: attachment; filename="Case_Report_<case_id>.pdf"`
- **PDF Contents Verified:**
  1. Header banner: ForensiTrack Digital Evidence & Chain of Custody Report.
  2. Case overview: Number, title, status, description, created timestamp.
  3. Assigned investigators table.
  4. Evidence inventory: Filenames, file sizes, wrapped 64-character SHA-256 hashes without text overflow.
  5. Chain-of-custody transfer history table.
  6. Cryptographic verification history table (MATCH / MISMATCH status).
  7. Investigation case notes.
  8. Legal certification and confidentiality footer.
- **Negative Test Case:** Unassigned investigator requests report -> `404 Not Found`.

---

## 3. Summary of Status Codes and Security Principles

| Status Code | Meaning | Example Trigger |
| :--- | :--- | :--- |
| `200 OK` | Request succeeded | Retrieve case, dashboard metrics, download evidence |
| `201 Created` | Resource created | Create case, register evidence, execute custody transfer |
| `204 No Content` | Action succeeded with no body | Unassign investigator from case |
| `400 Bad Request` | Invalid input or business violation | Empty upload, self-deactivation, transfer to same custodian |
| `401 Unauthorized` | Missing, invalid, or expired JWT | Token missing or signature verification failed |
| `403 Forbidden` | Insufficient role permissions | Investigator attempting admin action, inactive account |
| `404 Not Found` | Resource not found or unassigned case | Unknown ID, unassigned case (prevents enumeration) |
| `409 Conflict` | Unique constraint conflict | Duplicate case number, duplicate investigator assignment |
| `413 Payload Too Large` | Upload file exceeds 50MB | File exceeding configured size limit |
| `422 Unprocessable Entity` | Schema validation failure | Missing required body fields, invalid UUID string |
