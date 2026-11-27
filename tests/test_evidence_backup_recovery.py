import hashlib
import io
import uuid
from datetime import datetime, timezone
import pytest
from fastapi import status
from sqlalchemy import select

from src.entities.models import AuditLog, CustodyTransfer, Evidence, EvidenceRecovery, VerificationHistory
from src.evidence import service as evidence_service
from src.evidence.storage import StorageUnavailableError, storage_service


def _register_ev(client, case_id, ev_num, collector_id, filename="doc.txt", content=b"AUTHENTIC ORIGINAL BYTES", mime="text/plain"):
    client.post(f"/api/cases/{case_id}/assignments", json={"investigator_id": str(collector_id)})
    form_data = {
        "case_id": case_id,
        "evidence_number": ev_num,
        "collected_by": str(collector_id),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": (filename, io.BytesIO(content), mime)}
    return client.post("/api/evidence", data=form_data, files=files)


def test_two_copy_registration_and_hash_verification(admin_client, investigator_1, mock_storage):
    case = admin_client.post("/api/cases", json={"case_number": "REC-REG-001", "title": "Two Copy Case"}).json()
    content = b"TWO COPY FORENSIC EVIDENCE"
    expected_hash = hashlib.sha256(content).hexdigest()

    res = _register_ev(admin_client, case["id"], "EV-2COPY-001", investigator_1["id"], content=content)
    assert res.status_code == status.HTTP_201_CREATED
    ev = res.json()

    assert ev["sha256_hash"] == expected_hash
    assert ev["has_archive"] is True
    assert ev["is_recovered"] is False
    assert ev["storage_path"] in mock_storage.buckets["evidence"]
    assert ev["archive_storage_path"] in mock_storage.buckets["evidence-archive"]
    assert hashlib.sha256(mock_storage.buckets["evidence"][ev["storage_path"]]).hexdigest() == expected_hash
    assert hashlib.sha256(mock_storage.buckets["evidence-archive"][ev["archive_storage_path"]]).hexdigest() == expected_hash


def test_archive_upload_failure_rolls_back_primary_and_aborts(admin_client, investigator_1, mock_storage, db_session, monkeypatch):
    case = admin_client.post("/api/cases", json={"case_number": "REC-AFAIL-001", "title": "Archive Fail"}).json()
    orig_upload = mock_storage.upload_file

    def fail_archive_upload(storage_path, file_bytes, mime_type=None, *, bucket_name=None):
        if bucket_name == storage_service.archive_bucket:
            raise StorageUnavailableError("Archive bucket unreachable")
        return orig_upload(storage_path, file_bytes, mime_type, bucket_name=bucket_name)

    monkeypatch.setattr(storage_service, "upload_file", fail_archive_upload)

    res = _register_ev(admin_client, case["id"], "EV-AFAIL-001", investigator_1["id"])
    assert res.status_code == status.HTTP_502_BAD_GATEWAY
    assert mock_storage.buckets["evidence"] == {}
    assert mock_storage.buckets["evidence-archive"] == {}
    assert db_session.query(Evidence).filter(Evidence.evidence_number == "EV-AFAIL-001").count() == 0


def test_db_failure_after_two_uploads_cleans_up_both_buckets(admin_client, investigator_1, mock_storage):
    case = admin_client.post("/api/cases", json={"case_number": "REC-DBFAIL-001", "title": "DB Fail"}).json()

    first = _register_ev(admin_client, case["id"], "EV-DUP-REC-001", investigator_1["id"], filename="a.txt", content=b"FIRST").json()
    dup = _register_ev(admin_client, case["id"], "EV-DUP-REC-001", investigator_1["id"], filename="b.txt", content=b"SECOND")
    assert dup.status_code == status.HTTP_409_CONFLICT

    assert list(mock_storage.buckets["evidence"].keys()) == [first["storage_path"]]
    assert list(mock_storage.buckets["evidence-archive"].keys()) == [first["archive_storage_path"]]


def test_existing_evidence_archive_initialization_matching_vs_tampered(admin_client, investigator_1, mock_storage, db_session):
    case = admin_client.post("/api/cases", json={"case_number": "INIT-ARC-001", "title": "Init Archive"}).json()

    # Create pre-migration-like evidence without archive
    ev_match = _register_ev(admin_client, case["id"], "EV-INIT-MATCH", investigator_1["id"], content=b"MATCHING").json()
    ev_tamper = _register_ev(admin_client, case["id"], "EV-INIT-TAMP", investigator_1["id"], content=b"ORIGINAL").json()

    # Simulate legacy rows with no archive_storage_path
    for ev_data in (ev_match, ev_tamper):
        obj = db_session.get(Evidence, uuid.UUID(ev_data["id"]))
        obj.archive_storage_path = None
        mock_storage.buckets["evidence-archive"].pop(ev_data["archive_storage_path"], None)
    db_session.commit()

    # Tamper second item
    mock_storage.buckets["evidence"][ev_tamper["storage_path"]] = b"TAMPERED"

    # Matching item initializes archive cleanly
    ok_res = admin_client.post(f"/api/evidence/{ev_match['id']}/initialize-archive")
    assert ok_res.status_code == status.HTTP_200_OK
    assert ok_res.json()["has_archive"] is True

    # Tampered item is rejected from archive initialization
    bad_res = admin_client.post(f"/api/evidence/{ev_tamper['id']}/initialize-archive")
    assert bad_res.status_code == status.HTTP_409_CONFLICT
    assert "INTEGRITY_MISMATCH" in bad_res.json()["detail"]


def test_recover_from_protected_backup_preserves_altered_copy_and_history(
    client, as_user, admin_user, investigator_1, investigator_2, mock_storage, db_session
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "REC-BK-001", "title": "Backup Recovery"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    as_user(investigator_1)
    original_bytes = b"ORIGINAL EVIDENCE CONTENT"
    ev = _register_ev(client, case["id"], "EV-BK-001", investigator_1["id"], content=original_bytes).json()

    # Add custody transfer & verification mismatch history before recovery
    client.post(
        "/api/custody/transfer",
        json={"evidence_id": ev["id"], "to_custodian": str(investigator_2["id"]), "transfer_reason": "Lab review"},
    )

    tampered_bytes = b"COMPROMISED STORAGE BYTES"
    tampered_hash = hashlib.sha256(tampered_bytes).hexdigest()
    mock_storage.buckets["evidence"][ev["storage_path"]] = tampered_bytes

    as_user(admin_user)
    ver_before = client.post(f"/api/evidence/{ev['id']}/verify-stored").json()
    assert ver_before["match_result"] == "MISMATCH"

    # Examination download works before recovery
    exam_res = client.post(f"/api/evidence/{ev['id']}/examine-download", json={"reason": "Pre-recovery exam"})
    assert exam_res.status_code == status.HTTP_200_OK

    # Recover from protected backup
    rec_res = client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Restoring verified original after tampering"},
    )
    assert rec_res.status_code == status.HTTP_200_OK
    rec = rec_res.json()
    assert rec["recovery_method"] == "protected_backup"
    assert rec["registered_sha256"] == ev["sha256_hash"]
    assert rec["recovered_sha256"] == ev["sha256_hash"]
    assert rec["previous_object_status"] == "mismatched_preserved"
    assert rec["altered_sha256"] == tampered_hash
    assert rec["preserved_altered_path"] in mock_storage.buckets["evidence"]
    assert mock_storage.buckets["evidence"][rec["preserved_altered_path"]] == tampered_bytes
    assert rec["new_storage_path"] in mock_storage.buckets["evidence"]
    assert rec["new_storage_path"] != ev["storage_path"]

    # Original immutable fields, custody, and verification history preserved
    ev_after = client.get(f"/api/evidence/{ev['id']}").json()
    assert ev_after["storage_path"] == ev["storage_path"]
    assert ev_after["sha256_hash"] == ev["sha256_hash"]
    assert ev_after["is_recovered"] is True
    assert ev_after["active_storage_path"] == rec["new_storage_path"]
    assert len(client.get(f"/api/custody/evidence/{ev['id']}").json()) == 2
    assert len(client.get(f"/api/evidence/{ev['id']}/verification-history").json()) == 1

    # Subsequent stored verification and normal download now succeed
    ver_after = client.post(f"/api/evidence/{ev['id']}/verify-stored").json()
    assert ver_after["match_result"] == "MATCH"
    dl_after = client.get(f"/api/evidence/{ev['id']}/download")
    assert dl_after.status_code == status.HTTP_200_OK
    assert dl_after.content == original_bytes

    # Recovery history & audit log recorded
    hist = client.get(f"/api/evidence/{ev['id']}/recovery-history").json()
    assert len(hist) == 1
    audit = client.get(f"/api/audit?entity_id={ev['id']}&action=EVIDENCE_RECOVERED").json()
    assert audit["total"] == 1


def test_backup_missing_or_tampered_rejected(admin_client, investigator_1, mock_storage):
    case = admin_client.post("/api/cases", json={"case_number": "REC-BKBAD-001", "title": "Bad Backup"}).json()
    ev = _register_ev(admin_client, case["id"], "EV-BKBAD-001", investigator_1["id"], content=b"ORIG").json()

    # Tampered archive -> 409 BACKUP_INTEGRITY_MISMATCH
    mock_storage.buckets["evidence-archive"][ev["archive_storage_path"]] = b"TAMPERED ARCHIVE"
    bad_res = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Try tampered backup"},
    )
    assert bad_res.status_code == status.HTTP_409_CONFLICT
    assert "BACKUP_INTEGRITY_MISMATCH" in bad_res.json()["detail"]

    # Missing archive -> 404 BACKUP_MISSING
    del mock_storage.buckets["evidence-archive"][ev["archive_storage_path"]]
    miss_res = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Try missing backup"},
    )
    assert miss_res.status_code == status.HTTP_404_NOT_FOUND
    assert "BACKUP_MISSING" in miss_res.json()["detail"]


def test_recover_from_local_original_and_reject_mismatched_local(admin_client, investigator_1, mock_storage, db_session):
    case = admin_client.post("/api/cases", json={"case_number": "REC-LOC-001", "title": "Local Recovery"}).json()
    original_bytes = b"LOCAL PRESERVED ORIGINAL"
    ev = _register_ev(admin_client, case["id"], "EV-LOC-001", investigator_1["id"], content=original_bytes).json()

    # Simulate legacy item without archive and with tampered primary
    ev_obj = db_session.get(Evidence, uuid.UUID(ev["id"]))
    ev_obj.archive_storage_path = None
    db_session.commit()
    mock_storage.buckets["evidence-archive"].clear()
    mock_storage.buckets["evidence"][ev["storage_path"]] = b"TAMPERED"

    # Wrong local file rejected
    bad_local = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "local_original", "reason": "Wrong local file"},
        files={"local_file": ("wrong.txt", io.BytesIO(b"NOT ORIGINAL"), "text/plain")},
    )
    assert bad_local.status_code == status.HTTP_409_CONFLICT
    assert "LOCAL_HASH_MISMATCH" in bad_local.json()["detail"]

    # Valid local original succeeds and initializes archive
    ok_local = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "local_original", "reason": "Verified offline custodian copy"},
        files={"local_file": ("doc.txt", io.BytesIO(original_bytes), "text/plain")},
    )
    assert ok_local.status_code == status.HTTP_200_OK
    assert ok_local.json()["has_archive"] is True
    assert ok_local.json()["is_recovered"] is True


def test_preservation_failure_aborts_recovery(admin_client, investigator_1, mock_storage, monkeypatch):
    case = admin_client.post("/api/cases", json={"case_number": "REC-PFAIL-001", "title": "Preservation Fail"}).json()
    ev = _register_ev(admin_client, case["id"], "EV-PFAIL-001", investigator_1["id"], content=b"ORIGINAL").json()
    mock_storage.buckets["evidence"][ev["storage_path"]] = b"TAMPERED"

    orig_upload = mock_storage.upload_file

    def fail_altered_upload(storage_path, file_bytes, mime_type=None, *, bucket_name=None):
        if "/altered/" in storage_path:
            raise StorageUnavailableError("Cannot write altered copy")
        return orig_upload(storage_path, file_bytes, mime_type, bucket_name=bucket_name)

    monkeypatch.setattr(storage_service, "upload_file", fail_altered_upload)

    res = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Should abort when preservation fails"},
    )
    assert res.status_code == status.HTTP_502_BAD_GATEWAY
    assert "PRESERVATION_FAILED" in res.json()["detail"]

    ev_after = admin_client.get(f"/api/evidence/{ev['id']}").json()
    assert ev_after["is_recovered"] is False


def test_audit_failure_prevents_recovery_and_investigator_denied(
    client, as_user, admin_user, investigator_1, mock_storage, monkeypatch
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "REC-AUTH-001", "title": "Auth & Audit"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    ev = _register_ev(client, case["id"], "EV-AUTH-001", investigator_1["id"], content=b"ORIGINAL").json()
    mock_storage.buckets["evidence"][ev["storage_path"]] = b"TAMPERED"

    # Investigator denied
    as_user(investigator_1)
    inv_res = client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Investigator cannot recover"},
    )
    assert inv_res.status_code == status.HTTP_403_FORBIDDEN

    # Audit failure rolls back recovery
    as_user(admin_user)
    monkeypatch.setattr(evidence_service, "record_audit", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("Audit DB down")))
    fail_res = client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Audit failure test"},
    )
    assert fail_res.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert not any("/recovered/" in k for k in mock_storage.buckets["evidence"])


def test_sequential_recovery_requests_preserve_provenance(admin_client, investigator_1, mock_storage):
    case = admin_client.post("/api/cases", json={"case_number": "REC-CONC-001", "title": "Sequential Recovery"}).json()
    ev = _register_ev(admin_client, case["id"], "EV-CONC-001", investigator_1["id"], content=b"ORIGINAL").json()
    mock_storage.buckets["evidence"][ev["storage_path"]] = b"TAMPERED-1"

    r1 = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "First recovery"},
    )
    assert r1.status_code == status.HTTP_200_OK

    r2 = admin_client.post(
        f"/api/evidence/{ev['id']}/recover",
        data={"method": "protected_backup", "reason": "Second verification recovery"},
    )
    assert r2.status_code == status.HTTP_200_OK
    assert r2.json()["new_storage_path"] != r1.json()["new_storage_path"]
    assert r2.json()["previous_object_status"] == "matched"


def test_direct_recovery_audit_events_blocked_in_service(db_session, admin_user):
    from src.audit.service import record_audit

    for restricted_action in ("EVIDENCE_RECOVERED", "EVIDENCE_ARCHIVE_INITIALIZED"):
        with pytest.raises(ValueError) as exc_info:
            record_audit(
                db=db_session,
                actor_id=admin_user["id"],
                action=restricted_action,
                entity_type="EVIDENCE",
                entity_id=admin_user["id"],
            )
        assert f"Direct insertion of {restricted_action} audit events is prohibited" in str(exc_info.value)
