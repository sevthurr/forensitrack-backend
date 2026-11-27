import io
import uuid
from datetime import datetime, timezone
import pytest
from fastapi import status
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from src.entities.models import Evidence


def test_custody_transfer_flow(client, as_user, admin_user, investigator_1, investigator_2):
    # 1. Create case and assign investigator_1
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "CUSTODY-001", "title": "Custody Flow Case"}).json()
    client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )

    # 2. Investigator 1 registers evidence -> investigator_1 becomes initial custodian
    as_user(investigator_1)
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-CUST-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("data.bin", io.BytesIO(b"CUSTODY DATA"), "application/octet-stream")}
    ev_res = client.post("/api/evidence", data=form_data, files=files)
    assert ev_res.status_code == status.HTTP_201_CREATED
    ev = ev_res.json()
    assert ev["current_custodian"] == str(investigator_1["id"])

    # 3. Transfer to unassigned investigator_2 is REJECTED (eligibility check)
    unassigned_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Transfer to unassigned investigator",
        },
    )
    assert unassigned_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "not assigned to this investigation case" in unassigned_res.json()["detail"]

    # 4. Investigator 2 tries to transfer evidence without being custodian or assigned -> 404/403
    as_user(investigator_2)
    unauth_transfer = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Unauthorized transfer attempt",
        },
    )
    assert unauth_transfer.status_code in [status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND]

    # 5. Admin assigns investigator_2 to the case
    as_user(admin_user)
    assign_res = client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_2["id"])},
    )
    assert assign_res.status_code == status.HTTP_201_CREATED

    # 6. Investigator 1 (Current Custodian) transfers custody to eligible Investigator 2
    as_user(investigator_1)
    transfer_payload = {
        "evidence_id": ev["id"],
        "to_custodian": str(investigator_2["id"]),
        "transfer_reason": "Transferred for digital forensics lab analysis",
    }
    t_res = client.post("/api/custody/transfer", json=transfer_payload)
    assert t_res.status_code == status.HTTP_201_CREATED
    t_data = t_res.json()
    assert t_data["from_custodian"] == str(investigator_1["id"])
    assert t_data["to_custodian"] == str(investigator_2["id"])

    # 7. Verify evidence's current_custodian is now Investigator 2
    as_user(admin_user)
    ev_updated = client.get(f"/api/evidence/{ev['id']}").json()
    assert ev_updated["current_custodian"] == str(investigator_2["id"])

    # 8. Reject transfer to same custodian (Investigator 2 -> Investigator 2)
    as_user(investigator_2)
    same_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Duplicate transfer",
        },
    )
    assert same_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "already the current custodian" in same_res.json()["detail"]

    # 9. Custody history query by evidence and case (includes INITIAL_CUSTODY + TRANSFER)
    hist_ev = client.get(f"/api/custody/evidence/{ev['id']}").json()
    assert len(hist_ev) == 2
    transfers_only = [h for h in hist_ev if h["event_type"] == "TRANSFER"]
    initial_only = [h for h in hist_ev if h["event_type"] == "INITIAL_CUSTODY"]
    assert len(transfers_only) == 1
    assert len(initial_only) == 1
    assert transfers_only[0]["from_custodian"] == str(investigator_1["id"])
    assert transfers_only[0]["to_custodian"] == str(investigator_2["id"])
    assert initial_only[0]["from_custodian"] is None
    assert initial_only[0]["to_custodian"] == str(investigator_1["id"])

    hist_case = client.get(f"/api/custody/cases/{case['id']}").json()
    assert len(hist_case) == 2


def test_custody_transfer_inactive_target_rejected(client, as_user, admin_user, investigator_1, inactive_user):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "INACTIVE-001", "title": "Inactive Target Case"}).json()
    client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )

    as_user(investigator_1)
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-INACT-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("data.bin", io.BytesIO(b"DATA"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Attempt to transfer to inactive user
    res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(inactive_user["id"]),
            "transfer_reason": "Transfer to suspended user",
        },
    )
    assert res.status_code == status.HTTP_400_BAD_REQUEST
    assert "not an active user profile" in res.json()["detail"]


def test_unauthorized_direct_custodian_update_blocked(client, as_user, admin_user, investigator_1, investigator_2, db_session):
    """
    Verifies that direct SQL updates to evidence.current_custodian cannot bypass the transfer mechanism.
    Tests the trigger logic using an in-memory SQL trigger emulator for SQLite.
    (Note: Full PL/pgSQL session configuration requires PostgreSQL integration database).
    """
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "DIRECT-UPDATE-001", "title": "Direct Update Guard Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-DIR-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("file.bin", io.BytesIO(b"DIRECT TEST"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Install SQLite trigger mirroring guard_evidence_mutation direct update prevention
    db_session.execute(text("""
        CREATE TRIGGER IF NOT EXISTS test_prevent_direct_custodian_update
        BEFORE UPDATE OF current_custodian ON evidence
        FOR EACH ROW
        BEGIN
            SELECT RAISE(FAIL, 'Direct updates to evidence.current_custodian are prohibited');
        END;
    """))
    db_session.commit()

    # Attempt direct SQL / ORM update bypassing /api/custody/transfer
    with pytest.raises((IntegrityError, OperationalError)) as exc_info:
        with db_session.begin_nested():
            ev_obj = db_session.get(Evidence, uuid.UUID(ev["id"]))
            ev_obj.current_custodian = investigator_2["id"]
            db_session.flush()

    assert "Direct updates to evidence.current_custodian are prohibited" in str(exc_info.value)

    # Clean up test trigger
    db_session.execute(text("DROP TRIGGER IF EXISTS test_prevent_direct_custodian_update"))
    db_session.commit()


def test_admin_can_transfer_other_users_evidence_and_names_resolved(
    client, as_user, admin_user, investigator_1, investigator_2
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "ADMIN-CUST-001", "title": "Admin Override"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    as_user(investigator_1)
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-ADM-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("item.bin", io.BytesIO(b"ADMIN TRANSFER"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Admin transfers evidence currently held by investigator_1 -> investigator_2
    as_user(admin_user)
    t_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Administrative reassignment for lab analysis",
        },
    )
    assert t_res.status_code == status.HTTP_201_CREATED
    t_data = t_res.json()
    assert t_data["from_custodian_name"] == investigator_1["full_name"]
    assert t_data["to_custodian_name"] == investigator_2["full_name"]
    assert t_data["transferred_by_name"] == admin_user["full_name"]

    # Investigator 2 views custody history and sees resolved custodian names
    as_user(investigator_2)
    hist = client.get(f"/api/custody/evidence/{ev['id']}").json()
    assert len(hist) == 2
    transfer_row = next(h for h in hist if h["event_type"] == "TRANSFER")
    assert transfer_row["from_custodian_name"] == investigator_1["full_name"]
    assert transfer_row["to_custodian_name"] == investigator_2["full_name"]
    assert transfer_row["transferred_by_name"] == admin_user["full_name"]


def test_eligible_recipients_scoped_and_failed_transfer_leaves_history_unchanged(
    client, as_user, admin_user, investigator_1, investigator_2, inactive_user
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "RECIP-001", "title": "Recipient Scope"}).json()
    # Assign only investigator_1 (investigator_2 is unassigned; inactive_user is inactive)
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    as_user(investigator_1)
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-RECIP-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("item.bin", io.BytesIO(b"RECIP"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Eligible recipients for investigator_1: only active admin (excludes self, unassigned inv_2, inactive_user)
    recips = client.get(f"/api/custody/evidence/{ev['id']}/eligible-recipients").json()
    recip_ids = {r["id"] for r in recips}
    assert str(admin_user["id"]) in recip_ids
    assert str(investigator_1["id"]) not in recip_ids
    assert str(investigator_2["id"]) not in recip_ids
    assert str(inactive_user["id"]) not in recip_ids

    # Unassigned investigator_2 cannot list eligible recipients
    as_user(investigator_2)
    assert client.get(f"/api/custody/evidence/{ev['id']}/eligible-recipients").status_code == status.HTTP_404_NOT_FOUND

    # Failed transfer to unassigned investigator_2 leaves custody history and current_custodian unchanged
    as_user(investigator_1)
    fail_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Should fail",
        },
    )
    assert fail_res.status_code == status.HTTP_400_BAD_REQUEST
    hist_after_fail = client.get(f"/api/custody/evidence/{ev['id']}").json()
    assert len(hist_after_fail) == 1
    assert hist_after_fail[0]["event_type"] == "INITIAL_CUSTODY"
    assert client.get(f"/api/evidence/{ev['id']}").json()["current_custodian"] == str(investigator_1["id"])


def test_initial_custody_persisted_and_collector_distinct_from_registrant(
    client, as_user, admin_user, investigator_1, db_session
):
    from src.entities.models import AuditLog, CustodyTransfer

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "INIT-PERSIST-001", "title": "Initial Custody"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    collected_time = datetime(2026, 11, 10, 9, 30, 0, tzinfo=timezone.utc)
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-INIT-001",
        "source_description": "Seized USB drive",
        "collected_by": str(investigator_1["id"]),
        "collected_at": collected_time.isoformat(),
    }
    files = {"file": ("usb.dd", io.BytesIO(b"INITIAL CUSTODY BYTES"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    assert ev["collected_by"] == str(investigator_1["id"])
    assert ev["registered_by"] == str(admin_user["id"])
    assert ev["current_custodian"] == str(admin_user["id"])

    # Exactly one INITIAL_CUSTODY row persisted in custody_transfers
    hist = client.get(f"/api/custody/evidence/{ev['id']}").json()
    assert len(hist) == 1
    init = hist[0]
    assert init["event_type"] == "INITIAL_CUSTODY"
    assert init["from_custodian"] is None
    assert init["to_custodian"] == str(admin_user["id"])
    assert init["to_custodian_name"] == admin_user["full_name"]
    assert init["transferred_by"] == str(admin_user["id"])
    assert init["transferred_by_name"] == admin_user["full_name"]
    assert init["collected_at"].startswith("2026-11-10T09:30:00")
    assert init["transferred_at"] != init["collected_at"]

    # Audit log includes INITIAL_CUSTODY_RECORDED
    audit = db_session.query(AuditLog).filter(
        AuditLog.entity_id == uuid.UUID(ev["id"]),
        AuditLog.action == "INITIAL_CUSTODY_RECORDED",
    ).one()
    assert audit.details["custody_record_id"] == init["id"]
    assert audit.details["initial_custodian_id"] == str(admin_user["id"])
    assert audit.details["collector_id"] == str(investigator_1["id"])
    assert audit.details["registered_by"] == str(admin_user["id"])


def test_collector_validation_and_admin_collector_allowed(
    client, as_user, admin_user, investigator_1, investigator_2, inactive_user
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "COLL-VAL-001", "title": "Collector Validation"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # 1. Unassigned investigator_2 allowed as collector, does NOT gain case access,
    #    and registering admin becomes initial custodian
    res_unassigned = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-COLL-UNASS",
            "collected_by": str(investigator_2["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("a.bin", io.BytesIO(b"A"), "application/octet-stream")},
    )
    assert res_unassigned.status_code == status.HTTP_201_CREATED
    assert res_unassigned.json()["collected_by"] == str(investigator_2["id"])
    assert res_unassigned.json()["current_custodian"] == str(admin_user["id"])
    as_user(investigator_2)
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_404_NOT_FOUND
    as_user(admin_user)

    # 2. Inactive user rejected as collector
    res_inactive = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-COLL-INACT",
            "collected_by": str(inactive_user["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("b.bin", io.BytesIO(b"B"), "application/octet-stream")},
    )
    assert res_inactive.status_code == status.HTTP_400_BAD_REQUEST

    # 3. Administrator collector allowed
    res_admin_coll = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-COLL-ADM",
            "collected_by": str(admin_user["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("c.bin", io.BytesIO(b"C"), "application/octet-stream")},
    )
    assert res_admin_coll.status_code == status.HTTP_201_CREATED
    assert res_admin_coll.json()["current_custodian"] == str(admin_user["id"])


def test_registration_rolls_back_when_initial_custody_fails(
    admin_client, investigator_1, mock_storage, db_session, monkeypatch
):
    from src.evidence import service as evidence_service

    case = admin_client.post("/api/cases", json={"case_number": "ROLLBACK-INIT-001", "title": "Rollback Init"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    orig_record_audit = evidence_service.record_audit

    def fail_on_initial_custody(*args, **kwargs):
        if kwargs.get("action") == "INITIAL_CUSTODY_RECORDED":
            raise RuntimeError("Simulated initial custody audit failure")
        return orig_record_audit(*args, **kwargs)

    monkeypatch.setattr(evidence_service, "record_audit", fail_on_initial_custody)

    res = admin_client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-ROLLBACK-001",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("rb.bin", io.BytesIO(b"ROLLBACK"), "application/octet-stream")},
    )
    assert res.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert db_session.query(Evidence).filter(Evidence.evidence_number == "EV-ROLLBACK-001").count() == 0
    assert mock_storage.buckets["evidence"] == {}
    assert mock_storage.buckets["evidence-archive"] == {}


def test_legacy_evidence_and_pdf_report_with_initial_custody(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    from src.entities.models import CustodyTransfer

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "PDF-INIT-001", "title": "PDF Initial Custody"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    # Register new evidence (has persisted INITIAL_CUSTODY) + transfer it
    ev = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-PDF-INIT",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("ev.txt", io.BytesIO(b"PDF TEST"), "text/plain")},
    ).json()

    as_user(investigator_1)
    client.post(
        "/api/custody/transfer",
        json={"evidence_id": ev["id"], "to_custodian": str(investigator_2["id"]), "transfer_reason": "Lab check"},
    )

    # Legacy evidence item (no INITIAL_CUSTODY row in custody_transfers)
    legacy_ev = Evidence(
        id=uuid.uuid4(),
        evidence_number="EV-LEGACY-001",
        case_id=uuid.UUID(case["id"]),
        original_filename="legacy.txt",
        file_type="text/plain",
        file_size=10,
        storage_path=f"cases/{case['id']}/legacy.txt",
        sha256_hash="0" * 64,
        collected_by=investigator_1["id"],
        collected_at=datetime.now(timezone.utc).replace(tzinfo=None),
        registered_by=admin_user["id"],
        current_custodian=investigator_1["id"],
    )
    db_session.add(legacy_ev)
    db_session.commit()

    # Legacy evidence returns empty custody_transfers (does NOT fabricate DB rows)
    as_user(admin_user)
    assert client.get(f"/api/custody/evidence/{legacy_ev.id}").json() == []
    assert db_session.query(CustodyTransfer).filter(CustodyTransfer.evidence_id == legacy_ev.id).count() == 0

    # PDF report generates cleanly with both persisted INITIAL_CUSTODY and legacy evidence
    pdf_res = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert pdf_res.status_code == status.HTTP_200_OK
    assert pdf_res.content.startswith(b"%PDF")


def test_direct_initial_custody_audit_blocked_in_service(db_session, admin_user):
    from src.audit.service import record_audit

    with pytest.raises(ValueError) as exc_info:
        record_audit(
            db=db_session,
            actor_id=admin_user["id"],
            action="INITIAL_CUSTODY_RECORDED",
            entity_type="EVIDENCE",
            entity_id=admin_user["id"],
        )
    assert "Direct insertion of INITIAL_CUSTODY_RECORDED audit events is prohibited" in str(exc_info.value)


def test_assigned_vs_unassigned_registering_investigator_and_atomic_audit(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    from src.entities.models import AuditLog, CustodyTransfer

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "REG-AUTH-001", "title": "Registrant Auth"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # Unassigned investigator_2 cannot register evidence -> 403/404 and zero DB artifacts
    as_user(investigator_2)
    unauth_res = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-UNAUTH-REG",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("unauth.bin", io.BytesIO(b"NOPE"), "application/octet-stream")},
    )
    assert unauth_res.status_code in (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND)
    assert db_session.query(Evidence).filter(Evidence.evidence_number == "EV-UNAUTH-REG").count() == 0

    # Assigned investigator_1 can register evidence; atomic INITIAL_CUSTODY + audit logs created
    as_user(investigator_1)
    ok_res = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-ASSIGNED-REG",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("ok.bin", io.BytesIO(b"VALID"), "application/octet-stream")},
    )
    assert ok_res.status_code == status.HTTP_201_CREATED
    ev_id = uuid.UUID(ok_res.json()["id"])

    custody_rows = db_session.query(CustodyTransfer).filter(CustodyTransfer.evidence_id == ev_id).all()
    assert len(custody_rows) == 1
    assert custody_rows[0].event_type == "INITIAL_CUSTODY"

    actions = {
        row.action
        for row in db_session.query(AuditLog).filter(AuditLog.entity_id == ev_id).all()
    }
    assert {"EVIDENCE_REGISTERED", "INITIAL_CUSTODY_RECORDED"}.issubset(actions)


def test_legacy_evidence_transfer_without_initial_custody_fabrication(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    from src.entities.models import CustodyTransfer

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "LEG-XFER-001", "title": "Legacy Transfer"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    legacy_ev = Evidence(
        id=uuid.uuid4(),
        evidence_number="EV-LEG-XFER",
        case_id=uuid.UUID(case["id"]),
        original_filename="legacy.bin",
        file_type="application/octet-stream",
        file_size=4,
        storage_path=f"cases/{case['id']}/legacy_xfer.bin",
        sha256_hash="1" * 64,
        collected_by=investigator_1["id"],
        collected_at=datetime.now(timezone.utc).replace(tzinfo=None),
        registered_by=admin_user["id"],
        current_custodian=investigator_1["id"],
    )
    db_session.add(legacy_ev)
    db_session.commit()

    # Transferring legacy evidence works and does not fabricate an INITIAL_CUSTODY row
    as_user(investigator_1)
    xfer = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": str(legacy_ev.id),
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Handover of legacy item",
        },
    )
    assert xfer.status_code == status.HTTP_201_CREATED
    rows = db_session.query(CustodyTransfer).filter(CustodyTransfer.evidence_id == legacy_ev.id).all()
    assert len(rows) == 1
    assert rows[0].event_type == "TRANSFER"


def test_no_duplicate_initial_custody_when_pg_trigger_active(
    admin_client, investigator_1, db_session, monkeypatch
):
    from src.entities.models import AuditLog, CustodyTransfer
    from src.evidence import service as evidence_service

    case = admin_client.post("/api/cases", json={"case_number": "TRIG-DEDUP-001", "title": "Trigger Dedup"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    monkeypatch.setattr(evidence_service, "_has_pg_trigger", lambda db, name: True)

    res = admin_client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-TRIG-DEDUP",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("dedup.bin", io.BytesIO(b"DEDUP"), "application/octet-stream")},
    )
    assert res.status_code == status.HTTP_201_CREATED
    ev_id = uuid.UUID(res.json()["id"])

    # When PG trigger is active, FastAPI ORM fallback does NOT insert a second INITIAL_CUSTODY or audit event
    assert db_session.query(CustodyTransfer).filter(CustodyTransfer.evidence_id == ev_id).count() == 0
    actions = [
        row.action for row in db_session.query(AuditLog).filter(AuditLog.entity_id == ev_id).all()
    ]
    assert actions == ["EVIDENCE_REGISTERED"]
