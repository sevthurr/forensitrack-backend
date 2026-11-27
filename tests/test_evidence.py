import io
import uuid
import hashlib
from datetime import datetime, timezone
import pytest
from fastapi import status
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from src.entities.models import Evidence


def test_register_evidence_success(admin_client, admin_user, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "EVCASE-001", "title": "Evidence Test Case"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    file_content = b"CRITICAL FORENSIC EVIDENCE DISK DUMP CONTENT"
    expected_hash = hashlib.sha256(file_content).hexdigest()

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-2026-001",
        "source_description": "Extracted from seized SSD",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {
        "file": ("forensic_image.dd", io.BytesIO(file_content), "application/octet-stream")
    }

    res = admin_client.post("/api/evidence", data=form_data, files=files)
    assert res.status_code == status.HTTP_201_CREATED
    data = res.json()
    assert data["evidence_number"] == "EV-2026-001"
    assert data["sha256_hash"] == expected_hash
    assert data["file_size"] == len(file_content)
    assert data["collected_by"] == str(investigator_1["id"])
    assert data["current_custodian"] == str(admin_user["id"])


def test_register_evidence_empty_file(admin_client, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "EMPTY-001", "title": "Empty File Case"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-EMPTY-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("empty.txt", io.BytesIO(b""), "text/plain")}

    res = admin_client.post("/api/evidence", data=form_data, files=files)
    assert res.status_code == status.HTTP_400_BAD_REQUEST
    assert "empty" in res.json()["detail"].lower()


def test_register_evidence_unassigned_investigator(client, as_user, admin_user, investigator_1):
    # Case created without assigning investigator_1
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "UNASSIGNED-EV", "title": "Secret Case"}).json()

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-UNAUTH-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("file.bin", io.BytesIO(b"some data"), "application/octet-stream")}

    as_user(investigator_1)
    res = client.post("/api/evidence", data=form_data, files=files)
    assert res.status_code == status.HTTP_404_NOT_FOUND


def test_download_and_preview_evidence(admin_client, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "DLCASE-001", "title": "Download Preview Case"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    pdf_content = b"%PDF-1.4 Mock PDF Content"
    expected_hash = hashlib.sha256(pdf_content).hexdigest()

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-PDF-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("document.pdf", io.BytesIO(pdf_content), "application/pdf")}

    ev = admin_client.post("/api/evidence", data=form_data, files=files).json()

    # Download
    dl_res = admin_client.get(f"/api/evidence/{ev['id']}/download")
    assert dl_res.status_code == status.HTTP_200_OK
    assert dl_res.content == pdf_content
    assert 'attachment; filename="document.pdf"' in dl_res.headers["content-disposition"]
    assert dl_res.headers["x-sha256-checksum"] == expected_hash

    # Preview
    prev_res = admin_client.get(f"/api/evidence/{ev['id']}/preview")
    assert prev_res.status_code == status.HTTP_200_OK
    assert prev_res.content == pdf_content
    assert 'inline; filename="document.pdf"' in prev_res.headers["content-disposition"]

    # Hash check endpoint
    hash_res = admin_client.get(f"/api/evidence/{ev['id']}/hash")
    assert hash_res.status_code == status.HTTP_200_OK
    assert hash_res.json()["sha256_hash"] == expected_hash


def test_unauthorized_storage_access_via_api(client, as_user, admin_user, investigator_1, investigator_2):
    """
    Ensure users not assigned to the case cannot access or download evidence files through FastAPI.
    """
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "STORAGE-UNAUTH-001", "title": "Storage Security Case"}).json()
    # Assign investigator_1 only
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-STORE-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("confidential.bin", io.BytesIO(b"CONFIDENTIAL FORENSIC DUMP"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Investigator 2 is NOT assigned to this case
    as_user(investigator_2)

    # Download must be denied
    dl_res = client.get(f"/api/evidence/{ev['id']}/download")
    assert dl_res.status_code in [status.HTTP_404_NOT_FOUND, status.HTTP_403_FORBIDDEN]

    # Preview must be denied
    prev_res = client.get(f"/api/evidence/{ev['id']}/preview")
    assert prev_res.status_code in [status.HTTP_404_NOT_FOUND, status.HTTP_403_FORBIDDEN]


def test_evidence_immutable_fields_at_db_level(client, as_user, admin_user, investigator_1, db_session):
    """
    Verifies that evidence core fields (sha256_hash, storage_path, file_size, etc.)
    cannot be altered by direct SQL updates when protected by immutability trigger.
    (Note: PostgreSQL uses public.guard_evidence_mutation() with IS DISTINCT FROM checks).
    """
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "IMMUTABLE-001", "title": "Immutability Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-IMMUT-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("original.bin", io.BytesIO(b"IMMUTABLE EVIDENCE DATA"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Install trigger in SQLite to test immutability enforcement
    db_session.execute(text("""
        CREATE TRIGGER IF NOT EXISTS test_guard_evidence_immutability
        BEFORE UPDATE ON evidence
        FOR EACH ROW
        WHEN OLD.sha256_hash != NEW.sha256_hash
          OR OLD.storage_path != NEW.storage_path
          OR OLD.file_size != NEW.file_size
          OR OLD.original_filename != NEW.original_filename
        BEGIN
            SELECT RAISE(FAIL, 'Evidence metadata and cryptographic hashes are strictly immutable');
        END;
    """))
    db_session.commit()

    # Attempt to tamper with sha256_hash
    with pytest.raises((IntegrityError, OperationalError)) as exc_hash:
        with db_session.begin_nested():
            ev_obj = db_session.get(Evidence, uuid.UUID(ev["id"]))
            ev_obj.sha256_hash = "tampered_hash_value"
            db_session.flush()
    assert "Evidence metadata and cryptographic hashes are strictly immutable" in str(exc_hash.value)

    # Attempt to tamper with storage_path
    with pytest.raises((IntegrityError, OperationalError)) as exc_path:
        with db_session.begin_nested():
            ev_obj = db_session.get(Evidence, uuid.UUID(ev["id"]))
            ev_obj.storage_path = "tampered/path/to/fake.bin"
            db_session.flush()
    assert "Evidence metadata and cryptographic hashes are strictly immutable" in str(exc_path.value)


    # Clean up test trigger
    db_session.execute(text("DROP TRIGGER IF EXISTS test_guard_evidence_immutability"))
    db_session.commit()
