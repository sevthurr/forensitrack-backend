import io
import uuid
from datetime import datetime, timedelta, timezone
from fastapi import status

from src.entities.models import (
    AuditLog,
    UserEntityNotificationCursor,
    UserNotificationCursor,
    utc_now,
)


def _assert_empty_indicators(payload: dict) -> None:
    assert "server_time" in payload
    assert {k: v for k, v in payload.items() if k != "server_time"} == {
        "cases": False,
        "evidence": False,
        "unread_cases": {},
        "unread_evidence": [],
        "unread_case_evidence": [],
        "unread_custody": [],
        "unread_notes": [],
    }


def test_investigator_and_admin_notification_triggers_and_isolation(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    # Initialize cursors for all users at baseline so prior fixture setup is clean
    for u in (admin_user, investigator_1, investigator_2):
        as_user(u)
        assert client.post("/api/notifications/mark-read", json={"nav_section": "cases"}).status_code == 200
        assert client.post("/api/notifications/mark-read", json={"nav_section": "evidence"}).status_code == 200
        _assert_empty_indicators(client.get("/api/notifications/indicators").json())

    # 1. Admin creates a case and assigns investigator_1 (self-action -> Admin stays False)
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "NOTIF-001", "title": "Notif Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    _assert_empty_indicators(client.get("/api/notifications/indicators").json())

    # investigator_1 sees cases=True and case in unread_cases['overview']; unassigned investigator_2 sees empty
    as_user(investigator_1)
    inv_ind = client.get("/api/notifications/indicators").json()
    assert inv_ind["cases"] is True
    assert inv_ind["evidence"] is False
    assert inv_ind["unread_cases"] == {case["id"]: ["overview"]}
    as_user(investigator_2)
    _assert_empty_indicators(client.get("/api/notifications/indicators").json())

    # 2. Marking sidebar 'cases' as read clears sidebar dot, but keeps per-case row/tab dot until case is opened!
    as_user(investigator_1)
    assert client.post("/api/notifications/mark-read", json={"nav_section": "cases"}).status_code == 200
    after_sidebar = client.get("/api/notifications/indicators").json()
    assert after_sidebar["cases"] is False
    assert after_sidebar["unread_cases"] == {case["id"]: ["overview"]}

    # Opening the case overview tab clears 'overview'
    assert (
        client.post(
            "/api/notifications/mark-read",
            json={"nav_section": "cases", "entity_id": case["id"], "tab": "overview"},
        ).status_code
        == 200
    )
    assert client.get("/api/notifications/indicators").json()["unread_cases"] == {}

    # 3. investigator_1 adds a case note -> triggers auto-transition open->in_progress too
    #    Self-authored -> investigator_1 stays empty; Admin sees cases=True and ['overview', 'notes']!
    note_res = client.post(f"/api/cases/{case['id']}/notes", json={"content": "Investigator note"}).json()
    assert client.get("/api/notifications/indicators").json()["cases"] is False
    as_user(admin_user)
    adm_ind = client.get("/api/notifications/indicators").json()
    assert adm_ind["cases"] is True
    assert adm_ind["unread_cases"] == {case["id"]: ["overview", "notes"]}
    assert note_res["id"] in adm_ind["unread_notes"]
    client.post("/api/notifications/mark-read", json={"nav_section": "cases"})
    client.post("/api/notifications/mark-read", json={"nav_section": "cases", "entity_id": case["id"], "tab": "overview"})
    # Only 'notes' remains unread on that case
    assert client.get("/api/notifications/indicators").json()["unread_cases"] == {case["id"]: ["notes"]}
    client.post("/api/notifications/mark-read", json={"nav_section": "cases", "entity_id": case["id"], "tab": "notes"})
    assert client.get("/api/notifications/indicators").json()["unread_notes"] == []

    # 4. Admin registers evidence with unassigned investigator_2 as collector:
    #    - investigator_1 (assigned) sees evidence=True, unread_cases['evidence'], and unread_evidence=[ev_id]
    #    - investigator_2 (unassigned collector) sees empty
    client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-NOTIF-1",
            "collected_by": str(investigator_2["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("notif.bin", io.BytesIO(b"NOTIF EVIDENCE"), "application/octet-stream")},
    )
    as_user(investigator_2)
    _assert_empty_indicators(client.get("/api/notifications/indicators").json())
    as_user(investigator_1)
    ev_id = client.get(f"/api/evidence?case_id={case['id']}").json()["items"][0]["id"]
    inv_ev_ind = client.get("/api/notifications/indicators").json()
    assert inv_ev_ind["cases"] is True
    assert inv_ev_ind["evidence"] is True
    assert inv_ev_ind["unread_cases"] == {case["id"]: ["evidence"]}
    assert inv_ev_ind["unread_evidence"] == [ev_id]
    assert inv_ev_ind["unread_case_evidence"] == [ev_id]

    # Opening EvidenceDetail marks the evidence item read and clears BOTH EvidenceList and CaseDetail Evidence tab
    client.post("/api/notifications/mark-read", json={"nav_section": "evidence", "entity_id": ev_id})
    _assert_empty_indicators(client.get("/api/notifications/indicators").json())

    # Clear sidebar cursors before custody transfer test
    client.post("/api/notifications/mark-read", json={"nav_section": "cases"})
    client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})

    as_user(admin_user)
    xfer = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev_id,
            "to_custodian": str(investigator_1["id"]),
            "transfer_reason": "Handover for analysis",
        },
    )
    assert xfer.status_code == status.HTTP_201_CREATED
    as_user(investigator_1)
    inv_xfer_ind = client.get("/api/notifications/indicators").json()
    assert inv_xfer_ind["evidence"] is True
    assert inv_xfer_ind["unread_cases"] == {case["id"]: ["custody"]}
    assert inv_xfer_ind["unread_evidence"] == [ev_id]
    assert xfer.json()["id"] in inv_xfer_ind["unread_custody"]

    # Unassigned investigator_2 cannot mark unassigned case/evidence as read (404)
    as_user(investigator_2)
    assert (
        client.post(
            "/api/notifications/mark-read",
            json={"nav_section": "cases", "entity_id": case["id"], "tab": "overview"},
        ).status_code
        == status.HTTP_404_NOT_FOUND
    )

    # 5. Admin closes and archives the case -> investigator_1 sees cases=True and 'overview'
    as_user(investigator_1)
    client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})
    client.post("/api/notifications/mark-read", json={"nav_section": "cases", "entity_id": case["id"], "tab": "custody"})
    as_user(admin_user)
    client.patch(f"/api/cases/{case['id']}/status", json={"status": "closed"})
    client.post(f"/api/cases/{case['id']}/archive", json={"reason": "Investigation Completed"})
    as_user(investigator_1)
    inv_arch_ind = client.get("/api/notifications/indicators").json()
    assert inv_arch_ind["cases"] is True
    assert "overview" in inv_arch_ind["unread_cases"].get(case["id"], [])

    # 6. Unassigning investigator_1 removes unread indicator from that case
    as_user(admin_user)
    client.post(f"/api/cases/{case['id']}/unarchive")
    client.patch(f"/api/cases/{case['id']}/status", json={"status": "in_progress"})
    client.delete(f"/api/cases/{case['id']}/assignments/{investigator_1['id']}")
    as_user(investigator_1)
    assert client.get("/api/notifications/indicators").json()["cases"] is False
    assert client.get("/api/notifications/indicators").json()["unread_cases"] == {}


def test_admin_evidence_mismatch_notification_and_cursor_persistence(
    client, as_user, admin_user, investigator_1, db_session
):
    # Initialize cursors
    for u in (admin_user, investigator_1):
        as_user(u)
        client.post("/api/notifications/mark-read", json={"nav_section": "cases"})
        client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "NOTIF-MIS-1", "title": "Mismatch Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # Investigator registers evidence and verifies uploaded tampered file -> mismatch!
    as_user(investigator_1)
    ev = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-MIS-1",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("good.bin", io.BytesIO(b"ORIGINAL BYTES"), "application/octet-stream")},
    ).json()
    client.post(
        f"/api/evidence/{ev['id']}/verify-upload",
        files={"file": ("bad.bin", io.BytesIO(b"TAMPERED BYTES"), "application/octet-stream")},
    )

    # Admin sees evidence=True (from investigator registration + mismatch)
    as_user(admin_user)
    ind = client.get("/api/notifications/indicators").json()
    assert ind["cases"] is True
    assert ind["evidence"] is True
    assert "evidence" in ind["unread_cases"].get(case["id"], [])
    assert ev["id"] in ind["unread_evidence"]

    # Mark evidence read, keep cases unread -> persists across requests, no audit log created
    before_audit_count = db_session.query(AuditLog).count()
    res = client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})
    assert res.status_code == status.HTTP_200_OK
    assert db_session.query(AuditLog).count() == before_audit_count
    ind2 = client.get("/api/notifications/indicators").json()
    assert ind2["cases"] is True
    assert ind2["evidence"] is False

    # Cursor row exists in DB
    cursor = db_session.get(UserNotificationCursor, (admin_user["id"], "evidence"))
    assert cursor is not None

    # Invalid nav_section rejected
    assert client.post("/api/notifications/mark-read", json={"nav_section": "invalid"}).status_code == 422

    # Event created after mark-read (simulated slightly later) is not lost
    later_cursor_time = utc_now() - timedelta(seconds=5)
    cursor.last_read_at = later_cursor_time
    db_session.commit()
    as_user(investigator_1)
    client.post(
        f"/api/evidence/{ev['id']}/verify-upload",
        files={"file": ("bad2.bin", io.BytesIO(b"TAMPERED AGAIN"), "application/octet-stream")},
    )
    as_user(admin_user)
    assert client.get("/api/notifications/indicators").json()["evidence"] is True

    # Admin's OWN integrity mismatch does NOT trigger unread evidence dot for that Admin
    client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})
    assert client.get("/api/notifications/indicators").json()["evidence"] is False
    client.post(
        f"/api/evidence/{ev['id']}/verify-upload",
        files={"file": ("admin_bad.bin", io.BytesIO(b"ADMIN SELF MISMATCH"), "application/octet-stream")},
    )
    assert client.get("/api/notifications/indicators").json()["evidence"] is False


def test_notification_read_watermark_and_monotonic_cursor(
    client, as_user, admin_user, investigator_1, db_session
):
    for u in (admin_user, investigator_1):
        as_user(u)
        client.post("/api/notifications/mark-read", json={"nav_section": "cases"})
        client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "NOTIF-WM-1", "title": "Watermark Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # Capture server watermark BEFORE investigator adds a note
    as_user(admin_user)
    watermark = client.get("/api/notifications/indicators").json()["server_time"]

    # Investigator adds a note AFTER watermark was issued
    as_user(investigator_1)
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "In-flight note"})

    # Admin marks read using the earlier watermark: the post-watermark note must remain unread
    as_user(admin_user)
    res = client.post(
        "/api/notifications/mark-read",
        json={"nav_section": "cases", "entity_id": case["id"], "tab": "notes", "read_up_to": watermark},
    )
    assert res.status_code == status.HTTP_200_OK
    ind = client.get("/api/notifications/indicators").json()
    assert ind["cases"] is True
    assert "notes" in ind["unread_cases"].get(case["id"], [])

    # Future read_up_to is clamped to server time and does not move cursor into the future
    future_ts = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    client.post(
        "/api/notifications/mark-read",
        json={"nav_section": "cases", "entity_id": case["id"], "tab": "notes", "read_up_to": future_ts},
    )
    entity_cursor = db_session.get(
        UserEntityNotificationCursor, (admin_user["id"], "case", uuid.UUID(case["id"]), "notes")
    )
    assert entity_cursor is not None
    assert entity_cursor.last_read_at <= utc_now() + timedelta(seconds=2)

    # Older read_up_to cannot move an existing cursor backward
    recorded_ts = entity_cursor.last_read_at
    older_ts = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    client.post(
        "/api/notifications/mark-read",
        json={"nav_section": "cases", "entity_id": case["id"], "tab": "notes", "read_up_to": older_ts},
    )
    db_session.refresh(entity_cursor)
    assert entity_cursor.last_read_at == recorded_ts


def test_newly_assigned_investigator_ignores_pre_assignment_tabs(
    client, as_user, admin_user, investigator_1
):
    for u in (admin_user, investigator_1):
        as_user(u)
        client.post("/api/notifications/mark-read", json={"nav_section": "cases"})
        client.post("/api/notifications/mark-read", json={"nav_section": "evidence"})

    # Admin creates case, adds a note, and registers evidence BEFORE assigning investigator_1
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "NOTIF-PRE-1", "title": "Pre-Assign Case"}).json()
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Pre-assignment note"})
    client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-PRE-1",
            "collected_by": str(admin_user["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("pre.bin", io.BytesIO(b"PRE ASSIGN"), "application/octet-stream")},
    )

    # Now assign investigator_1
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # investigator_1 sees ONLY 'overview' for the new assignment, not pre-assignment notes/evidence
    as_user(investigator_1)
    ind = client.get("/api/notifications/indicators").json()
    assert ind["cases"] is True
    assert ind["evidence"] is False
    assert ind["unread_cases"] == {case["id"]: ["overview"]}
    assert ind["unread_evidence"] == []

    # A new note added AFTER assignment DOES light up the 'notes' tab
    as_user(admin_user)
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Post-assignment note"})
    as_user(investigator_1)
    ind_after = client.get("/api/notifications/indicators").json()
    assert set(ind_after["unread_cases"].get(case["id"], [])) == {"overview", "notes"}


def test_normalize_utc_naive_handles_aware_and_naive_datetimes():
    from src.notifications.service import _normalize_utc_naive

    naive = datetime(2026, 12, 7, 14, 30, 0)
    aware_utc = datetime(2026, 12, 7, 14, 30, 0, tzinfo=timezone.utc)
    aware_plus8 = datetime(2026, 12, 7, 22, 30, 0, tzinfo=timezone(timedelta(hours=8)))

    assert _normalize_utc_naive(naive) == naive
    assert _normalize_utc_naive(aware_utc) == naive
    assert _normalize_utc_naive(aware_plus8) == naive
    assert _normalize_utc_naive(aware_utc).tzinfo is None


def test_x_server_time_header_present(client, as_user, admin_user):
    as_user(admin_user)
    resp = client.get("/api/notifications/indicators")
    assert resp.status_code == 200
    assert "x-server-time" in resp.headers
