import hashlib
import io
import uuid
from datetime import datetime, timezone
from fastapi import status
from sqlalchemy import select

from src.auth.dependencies import get_authenticated_profile, get_current_user
from src.entities.models import AuditLog, Evidence
from src.evidence import service as evidence_service
from src.evidence.storage import StorageUnavailableError, storage_service
from src.main import app


def _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage, filename="tampering-test.txt"):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": f"EXAM-{uuid.uuid4().hex[:6]}", "title": "Exam Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    original_bytes = b"ORIGINAL AUTHENTIC EVIDENCE"
    form_data = {
        "case_id": case["id"],
        "evidence_number": f"EV-{uuid.uuid4().hex[:6]}",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": (filename, io.BytesIO(original_bytes), "text/plain")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    tampered_bytes = b"MODIFIED TAMPERED BYTES FOR FORENSIC EXAMINATION"
    mock_storage.objects[ev["storage_path"]] = tampered_bytes
    return ev, original_bytes, tampered_bytes


def test_admin_can_examine_mismatched_evidence_and_audit_is_recorded(
    client, as_user, admin_user, investigator_1, mock_storage, db_session
):
    ev, _, tampered_bytes = _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage)
    tampered_hash = hashlib.sha256(tampered_bytes).hexdigest()

    as_user(admin_user)
    res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Investigating unauthorized storage modification"},
    )
    assert res.status_code == status.HTTP_200_OK
    assert res.content == tampered_bytes
    assert hashlib.sha256(res.content).hexdigest() == tampered_hash

    # Safe headers & filename
    assert res.headers["content-type"].startswith("application/octet-stream")
    assert 'attachment; filename="tampering-test_FORENSIC_EXAMINATION.txt"' in res.headers["content-disposition"]
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("cache-control") == "no-store"
    assert res.headers.get("x-examination-sha256") == tampered_hash
    assert res.headers.get("x-registered-sha256") == ev["sha256_hash"]

    # Normal preview/download still blocked
    assert client.get(f"/api/evidence/{ev['id']}/download").status_code == status.HTTP_409_CONFLICT
    assert client.get(f"/api/evidence/{ev['id']}/preview").status_code == status.HTTP_409_CONFLICT

    # Registered hash unchanged
    ev_db = db_session.get(Evidence, uuid.UUID(ev["id"]))
    assert ev_db.sha256_hash == ev["sha256_hash"]

    # Audit event recorded with full details
    logs = db_session.scalars(
        select(AuditLog).where(
            AuditLog.entity_id == uuid.UUID(ev["id"]),
            AuditLog.action == "EVIDENCE_FORENSIC_EXAMINATION_DOWNLOAD",
        )
    ).all()
    assert len(logs) == 1
    details = logs[0].details
    assert logs[0].actor_id == admin_user["id"]
    assert details["case_id"] == ev["case_id"]
    assert details["registered_sha256"] == ev["sha256_hash"]
    assert details["calculated_sha256"] == tampered_hash
    assert details["reason"] == "Investigating unauthorized storage modification"
    assert details["outcome"] == "MISMATCH_EXAMINATION_DOWNLOADED"
    assert "examined_at" in details

    # Repeated examination download creates a second independent audit entry
    res2 = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Second forensic copy for lab review"},
    )
    assert res2.status_code == status.HTTP_200_OK
    logs2 = db_session.scalars(
        select(AuditLog).where(
            AuditLog.entity_id == uuid.UUID(ev["id"]),
            AuditLog.action == "EVIDENCE_FORENSIC_EXAMINATION_DOWNLOAD",
        )
    ).all()
    assert len(logs2) == 2


def test_investigator_denied_examination_download(client, as_user, admin_user, investigator_1, mock_storage):
    ev, _, _ = _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage)

    as_user(investigator_1)
    res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Investigator attempting examination download"},
    )
    assert res.status_code == status.HTTP_403_FORBIDDEN


def test_unauthenticated_and_aal1_rejected(client, as_user, admin_user, investigator_1, mock_storage):
    ev, _, _ = _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage)

    # Clear auth override -> unauthenticated request must return 401
    app.dependency_overrides.pop(get_current_user, None)
    unauth_res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "No token"},
    )
    assert unauth_res.status_code == status.HTTP_401_UNAUTHORIZED

    # AAL1 authenticated admin -> must be rejected with 403 by get_current_user
    aal1_admin = {**admin_user, "aal": "aal1"}
    app.dependency_overrides[get_authenticated_profile] = lambda: aal1_admin
    try:
        aal1_res = client.post(
            f"/api/evidence/{ev['id']}/examine-download",
            json={"reason": "AAL1 session"},
        )
        assert aal1_res.status_code == status.HTTP_403_FORBIDDEN
    finally:
        app.dependency_overrides.pop(get_authenticated_profile, None)


def test_empty_reason_rejected(client, as_user, admin_user, investigator_1, mock_storage):
    ev, _, _ = _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage)
    as_user(admin_user)

    for bad_reason in ["", "   ", "\t\n"]:
        res = client.post(
            f"/api/evidence/{ev['id']}/examine-download",
            json={"reason": bad_reason},
        )
        assert res.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT


def test_matching_file_rejected_from_examination_download(admin_client, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "MATCH-EXAM-001", "title": "Match Exam"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-MATCH-EXAM-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("clean.txt", io.BytesIO(b"UNCHANGED BYTES"), "text/plain")}
    ev = admin_client.post("/api/evidence", data=form_data, files=files).json()

    res = admin_client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Attempting examination on unmodified file"},
    )
    assert res.status_code == status.HTTP_409_CONFLICT
    assert "INTEGRITY_MATCH" in res.json()["detail"]


def test_missing_file_and_storage_error_on_examination_download(
    client, as_user, admin_user, investigator_1, mock_storage, monkeypatch
):
    ev, _, _ = _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage)
    as_user(admin_user)

    # Missing file -> 404 FILE_NOT_FOUND
    del mock_storage.objects[ev["storage_path"]]
    miss_res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Check missing file"},
    )
    assert miss_res.status_code == status.HTTP_404_NOT_FOUND
    assert "FILE_NOT_FOUND" in miss_res.json()["detail"]

    # Storage unavailable -> 502 STORAGE_ERROR
    def fail_download(*args, **kwargs):
        raise StorageUnavailableError("Storage outage")

    monkeypatch.setattr(storage_service, "download_file", fail_download)
    err_res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Check storage error"},
    )
    assert err_res.status_code == status.HTTP_502_BAD_GATEWAY
    assert "STORAGE_ERROR" in err_res.json()["detail"]


def test_audit_failure_denies_examination_download(
    client, as_user, admin_user, investigator_1, mock_storage, monkeypatch
):
    ev, _, tampered_bytes = _setup_tampered_evidence(client, as_user, admin_user, investigator_1, mock_storage)
    as_user(admin_user)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated audit write failure")

    monkeypatch.setattr(evidence_service, "record_audit", fail_audit)

    res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Should fail when audit fails"},
    )
    assert res.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert tampered_bytes not in res.content


def test_examination_filename_sanitization(
    client, as_user, admin_user, investigator_1, mock_storage
):
    ev, _, _ = _setup_tampered_evidence(
        client, as_user, admin_user, investigator_1, mock_storage, filename='../../evil"name\r\n.txt'
    )
    as_user(admin_user)

    res = client.post(
        f"/api/evidence/{ev['id']}/examine-download",
        json={"reason": "Verify filename sanitization"},
    )
    assert res.status_code == status.HTTP_200_OK
    disp = res.headers["content-disposition"]
    assert "_FORENSIC_EXAMINATION.txt" in disp
    assert ".." not in disp
    assert "\r" not in disp and "\n" not in disp
