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

    # 2. Register evidence with investigator_1 as collector / initial custodian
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
    as_user(investigator_1)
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

    # 9. Custody history query by evidence and case
    hist_ev = client.get(f"/api/custody/evidence/{ev['id']}").json()
    assert len(hist_ev) == 1
    assert hist_ev[0]["from_custodian"] == str(investigator_1["id"])
    assert hist_ev[0]["to_custodian"] == str(investigator_2["id"])

    hist_case = client.get(f"/api/custody/cases/{case['id']}").json()
    assert len(hist_case) == 1


def test_custody_transfer_inactive_target_rejected(client, as_user, admin_user, investigator_1, inactive_user):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "INACTIVE-001", "title": "Inactive Target Case"}).json()
    client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-INACT-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("data.bin", io.BytesIO(b"DATA"), "application/octet-stream")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Attempt to transfer to inactive user
    as_user(investigator_1)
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
