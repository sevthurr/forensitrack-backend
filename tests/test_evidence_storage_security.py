import io
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock
import pytest
from fastapi import status
from sqlalchemy import select

from src.core.config import settings
from src.entities.models import AuditLog, Evidence, VerificationHistory
from src.evidence.storage import (
    StorageConfigurationError,
    StorageConflictError,
    StorageFileNotFoundError,
    StorageService,
    StorageUnavailableError,
    storage_service,
)


# ---------------------------------------------------------------------------
# Unit tests for StorageService (real class behavior with mocked Supabase SDK)
# ---------------------------------------------------------------------------


def test_storage_service_requires_service_role_key(monkeypatch):
    monkeypatch.setattr(settings, "supabase_service_role_key", None)
    svc = StorageService()
    with pytest.raises(StorageConfigurationError):
        svc.get_client()


def test_storage_service_upload_uses_no_upsert(monkeypatch):
    svc = StorageService()
    mock_bucket = MagicMock()
    mock_client = MagicMock()
    mock_client.storage.from_.return_value = mock_bucket
    monkeypatch.setattr(svc, "get_client", lambda: mock_client)

    path = svc.upload_file("cases/c1/ev1_file.bin", b"EVIDENCE", "application/octet-stream")
    assert path == "cases/c1/ev1_file.bin"
    mock_bucket.upload.assert_called_once_with(
        path="cases/c1/ev1_file.bin",
        file=b"EVIDENCE",
        file_options={"content-type": "application/octet-stream", "x-upsert": "false"},
    )


def test_storage_service_rejects_overwrite_conflict(monkeypatch):
    svc = StorageService()
    mock_bucket = MagicMock()
    mock_bucket.upload.side_effect = Exception("409 Duplicate: The resource already exists")
    mock_client = MagicMock()
    mock_client.storage.from_.return_value = mock_bucket
    monkeypatch.setattr(svc, "get_client", lambda: mock_client)

    with pytest.raises(StorageConflictError):
        svc.upload_file("cases/c1/ev1_file.bin", b"NEW", "application/octet-stream")


def test_storage_service_raises_on_upload_and_download_failures(monkeypatch):
    svc = StorageService()
    mock_bucket = MagicMock()
    mock_bucket.upload.side_effect = RuntimeError("Connection timeout")
    mock_bucket.download.side_effect = Exception("404 Object not found")
    mock_client = MagicMock()
    mock_client.storage.from_.return_value = mock_bucket
    monkeypatch.setattr(svc, "get_client", lambda: mock_client)

    with pytest.raises(StorageUnavailableError):
        svc.upload_file("cases/c1/ev1_file.bin", b"DATA", "application/octet-stream")

    with pytest.raises(StorageFileNotFoundError):
        svc.download_file("cases/c1/missing.bin")


# ---------------------------------------------------------------------------
# API / Service tests using explicit InMemoryTestStorage double (mock_storage)
# ---------------------------------------------------------------------------


def _register_sample(client, case_id, ev_num, collector_id, filename="sample.txt", content=b"FORENSIC BYTES", mime="text/plain"):
    client.post(f"/api/cases/{case_id}/assignments", json={"investigator_id": str(collector_id)})
    form_data = {
        "case_id": case_id,
        "evidence_number": ev_num,
        "collected_by": str(collector_id),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": (filename, io.BytesIO(content), mime)}
    return client.post("/api/evidence", data=form_data, files=files)


def test_supabase_upload_failure_aborts_registration(admin_client, investigator_1, db_session, monkeypatch):
    case = admin_client.post("/api/cases", json={"case_number": "UPFAIL-001", "title": "Upload Failure"}).json()

    def fail_upload(*args, **kwargs):
        raise StorageUnavailableError("Bucket unreachable")

    monkeypatch.setattr(storage_service, "upload_file", fail_upload)

    res = _register_sample(admin_client, case["id"], "EV-UPFAIL-001", investigator_1["id"])
    assert res.status_code == status.HTTP_502_BAD_GATEWAY
    assert "upload failed" in res.json()["detail"].lower()

    # No Evidence row should exist
    ev_count = db_session.query(Evidence).filter(Evidence.evidence_number == "EV-UPFAIL-001").count()
    assert ev_count == 0


def test_missing_stored_file_returns_file_not_found(admin_client, investigator_1, mock_storage, db_session):
    case = admin_client.post("/api/cases", json={"case_number": "MISS-001", "title": "Missing File"}).json()
    ev = _register_sample(admin_client, case["id"], "EV-MISS-001", investigator_1["id"]).json()

    # Simulate file missing from Supabase Storage
    del mock_storage.objects[ev["storage_path"]]

    ver_res = admin_client.post(f"/api/evidence/{ev['id']}/verify-stored")
    assert ver_res.status_code == status.HTTP_404_NOT_FOUND
    assert "FILE_NOT_FOUND" in ver_res.json()["detail"]

    # Must NOT record a successful VerificationHistory entry
    hist_count = (
        db_session.query(VerificationHistory)
        .filter(VerificationHistory.evidence_id == uuid.UUID(ev["id"]))
        .count()
    )
    assert hist_count == 0

    dl_res = admin_client.get(f"/api/evidence/{ev['id']}/download")
    assert dl_res.status_code == status.HTTP_404_NOT_FOUND
    assert "FILE_NOT_FOUND" in dl_res.json()["detail"]


def test_storage_error_during_verification(admin_client, investigator_1, monkeypatch):
    case = admin_client.post("/api/cases", json={"case_number": "STERR-001", "title": "Storage Error"}).json()
    ev = _register_sample(admin_client, case["id"], "EV-STERR-001", investigator_1["id"]).json()

    def fail_download(*args, **kwargs):
        raise StorageUnavailableError("503 Service Unavailable")

    monkeypatch.setattr(storage_service, "download_file", fail_download)

    ver_res = admin_client.post(f"/api/evidence/{ev['id']}/verify-stored")
    assert ver_res.status_code == status.HTTP_502_BAD_GATEWAY
    assert "STORAGE_ERROR" in ver_res.json()["detail"]


def test_db_failure_after_upload_cleans_up_only_new_object(admin_client, investigator_1, mock_storage):
    case = admin_client.post("/api/cases", json={"case_number": "CLEANUP-001", "title": "Cleanup Case"}).json()

    # 1. Register first valid evidence item
    first = _register_sample(admin_client, case["id"], "EV-DUP-001", investigator_1["id"], filename="first.bin", content=b"FIRST")
    assert first.status_code == status.HTTP_201_CREATED
    first_path = first.json()["storage_path"]
    assert first_path in mock_storage.objects

    # 2. Attempt to register duplicate evidence_number -> upload succeeds, DB IntegrityError triggers rollback & cleanup
    second = _register_sample(admin_client, case["id"], "EV-DUP-001", investigator_1["id"], filename="second.bin", content=b"SECOND")
    assert second.status_code == status.HTTP_409_CONFLICT

    # Only the first registered object must remain in storage; the orphaned second object must be cleaned up
    assert list(mock_storage.objects.keys()) == [first_path]
    assert mock_storage.objects[first_path] == b"FIRST"


def test_overwrite_conflict_returns_409(admin_client, investigator_1, monkeypatch):
    case = admin_client.post("/api/cases", json={"case_number": "OVW-001", "title": "Overwrite Case"}).json()

    def conflict_upload(*args, **kwargs):
        raise StorageConflictError("Evidence object already exists and cannot be overwritten.")

    monkeypatch.setattr(storage_service, "upload_file", conflict_upload)

    res = _register_sample(admin_client, case["id"], "EV-OVW-001", investigator_1["id"])
    assert res.status_code == status.HTTP_409_CONFLICT


def test_download_and_preview_block_tampered_evidence(admin_client, investigator_1, mock_storage, db_session):
    case = admin_client.post("/api/cases", json={"case_number": "TAMPER-DL-001", "title": "Tamper Download"}).json()
    ev = _register_sample(
        admin_client,
        case["id"],
        "EV-TAMP-001",
        investigator_1["id"],
        filename="report.txt",
        content=b"AUTHENTIC CONTENT",
        mime="text/plain",
    ).json()

    # Tamper bytes in storage
    mock_storage.objects[ev["storage_path"]] = b"TAMPERED CONTENT"

    dl_res = admin_client.get(f"/api/evidence/{ev['id']}/download")
    assert dl_res.status_code == status.HTTP_409_CONFLICT
    assert "INTEGRITY_MISMATCH" in dl_res.json()["detail"]

    prev_res = admin_client.get(f"/api/evidence/{ev['id']}/preview")
    assert prev_res.status_code == status.HTTP_409_CONFLICT
    assert "INTEGRITY_MISMATCH" in prev_res.json()["detail"]

    # Audit log should record the mismatch attempts
    mismatch_logs = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "EVIDENCE_INTEGRITY_MISMATCH")
    ).all()
    assert len(mismatch_logs) == 2


@pytest.mark.parametrize(
    "filename,mime_type",
    [
        ("malicious.html", "text/html"),
        ("malicious.svg", "image/svg+xml"),
    ],
)
def test_unsafe_html_and_svg_preview_forced_to_safe_attachment(admin_client, investigator_1, filename, mime_type):
    case = admin_client.post("/api/cases", json={"case_number": f"XSS-{filename}", "title": "XSS Preview"}).json()
    payload = b"<svg onload=alert(1)></svg>" if mime_type == "image/svg+xml" else b"<script>alert(1)</script>"
    ev = _register_sample(
        admin_client,
        case["id"],
        f"EV-{filename}",
        investigator_1["id"],
        filename=filename,
        content=payload,
        mime=mime_type,
    ).json()

    prev_res = admin_client.get(f"/api/evidence/{ev['id']}/preview")
    assert prev_res.status_code == status.HTTP_200_OK
    assert prev_res.headers["content-disposition"].startswith("attachment;")
    assert prev_res.headers["content-type"].startswith("application/octet-stream")
    assert prev_res.headers.get("x-content-type-options") == "nosniff"


def test_safe_preview_includes_security_headers(admin_client, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "SAFE-PREV-001", "title": "Safe Preview"}).json()
    ev = _register_sample(
        admin_client,
        case["id"],
        "EV-SAFE-001",
        investigator_1["id"],
        filename="notes.txt",
        content=b"Safe forensic notes",
        mime="text/plain",
    ).json()

    prev_res = admin_client.get(f"/api/evidence/{ev['id']}/preview")
    assert prev_res.status_code == status.HTTP_200_OK
    assert prev_res.headers["content-disposition"].startswith("inline;")
    assert prev_res.headers.get("x-content-type-options") == "nosniff"
    assert "default-src 'none'" in prev_res.headers.get("content-security-policy", "")
    assert prev_res.headers.get("cache-control") == "no-store"
