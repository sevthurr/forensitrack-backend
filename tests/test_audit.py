from datetime import datetime, timedelta, timezone
import pytest
from fastapi import status

from src.auth.dependencies import get_authenticated_profile, get_current_user
from src.entities.models import AuditLog
from src.main import app


def test_audit_logging_and_admin_retrieval(client, as_user, admin_user, investigator_1):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "AUDIT-001", "title": "Audited Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    as_user(investigator_1)
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Investigator note"})

    # Admin retrieves system-wide audit logs (Admin + Investigator actions)
    as_user(admin_user)
    res = client.get("/api/audit")
    assert res.status_code == status.HTTP_200_OK
    data = res.json()
    assert data["total"] >= 3
    actions = {item["action"] for item in data["items"]}
    actor_ids = {item["actor_id"] for item in data["items"]}
    assert "CASE_CREATED" in actions
    assert "CASE_NOTE_ADDED" in actions
    assert str(admin_user["id"]) in actor_ids
    assert str(investigator_1["id"]) in actor_ids

    # Filtering by action
    res_filtered = client.get("/api/audit?action=CASE_CREATED")
    assert res_filtered.status_code == status.HTTP_200_OK
    for item in res_filtered.json()["items"]:
        assert item["action"] == "CASE_CREATED"


def test_investigator_sees_only_own_audit_logs_and_excludes_others_and_system(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "AUDIT-SCOPE-001", "title": "Shared Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    # Investigator 1 adds a note (and has a login log with session_id)
    as_user(investigator_1)
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Note by Inv 1"})
    db_session.add(
        AuditLog(
            actor_id=investigator_1["id"],
            action="USER_LOGIN",
            entity_type="AUTH",
            entity_id=investigator_1["id"],
            details={"role": "investigator", "aal": "aal2", "session_id": "secret-session-uuid"},
        )
    )

    # Investigator 2 adds a note on the same case
    as_user(investigator_2)
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Note by Inv 2"})

    # Actor-less system entry
    db_session.add(
        AuditLog(
            actor_id=None,
            action="SYSTEM_MAINTENANCE",
            entity_type="SYSTEM",
            details={"info": "internal"},
        )
    )
    db_session.commit()

    # Investigator 1 queries /api/audit -> sees ONLY Investigator 1's entries
    as_user(investigator_1)
    res = client.get("/api/audit")
    assert res.status_code == status.HTTP_200_OK
    data = res.json()
    assert data["total"] == 3
    assert len(data["items"]) == 3
    for item in data["items"]:
        assert item["actor_id"] == str(investigator_1["id"])
        assert "session_id" not in item["details"]
    actions = {item["action"] for item in data["items"]}
    assert actions == {"CASE_NOTE_ADDED", "CASE_STATUS_CHANGED", "USER_LOGIN"}

    # Admin still sees session_id and all actors
    as_user(admin_user)
    admin_login_logs = client.get(f"/api/audit?actor_id={investigator_1['id']}&action=USER_LOGIN").json()
    assert admin_login_logs["total"] == 1
    assert admin_login_logs["items"][0]["details"]["session_id"] == "secret-session-uuid"


def test_investigator_cannot_bypass_scope_via_actor_id_or_filters_or_pagination(
    client, as_user, admin_user, investigator_1, investigator_2
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "AUDIT-BYPASS-001", "title": "Bypass Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    as_user(investigator_1)
    for idx in range(3):
        client.post(f"/api/cases/{case['id']}/notes", json={"content": f"Inv 1 note {idx}"})

    # Explicit actor_id for admin or another investigator -> 403 Forbidden
    assert client.get(f"/api/audit?actor_id={admin_user['id']}").status_code == status.HTTP_403_FORBIDDEN
    assert client.get(f"/api/audit?actor_id={investigator_2['id']}").status_code == status.HTTP_403_FORBIDDEN

    # Explicit own actor_id works and remains scoped
    own_res = client.get(f"/api/audit?actor_id={investigator_1['id']}")
    assert own_res.status_code == status.HTTP_200_OK
    assert own_res.json()["total"] == 4

    # Action filter for Admin-only action returns 0 rows for Investigator
    admin_action_res = client.get("/api/audit?action=CASE_CREATED")
    assert admin_action_res.status_code == status.HTTP_200_OK
    assert admin_action_res.json()["total"] == 0
    assert admin_action_res.json()["items"] == []

    # Date range + pagination counts reflect only Investigator's own rows
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    start = (now - timedelta(hours=1)).isoformat()
    end = (now + timedelta(hours=1)).isoformat()
    paged = client.get(f"/api/audit?start_date={start}&end_date={end}&skip=1&limit=2")
    assert paged.status_code == status.HTTP_200_OK
    assert paged.json()["total"] == 4
    assert len(paged.json()["items"]) == 2
    for item in paged.json()["items"]:
        assert item["actor_id"] == str(investigator_1["id"])


def test_audit_logs_reject_unauthenticated_aal1_and_inactive_users(
    client, investigator_1, inactive_user, monkeypatch
):
    from src.auth import dependencies as auth_deps

    # Unauthenticated
    app.dependency_overrides.pop(get_current_user, None)
    assert client.get("/api/audit").status_code == status.HTTP_401_UNAUTHORIZED

    # AAL1 session
    aal1_inv = {**investigator_1, "aal": "aal1"}
    app.dependency_overrides[get_authenticated_profile] = lambda: aal1_inv
    try:
        assert client.get("/api/audit").status_code == status.HTTP_403_FORBIDDEN
    finally:
        app.dependency_overrides.pop(get_authenticated_profile, None)

    # Inactive user via real JWT validation path -> 403 Forbidden
    monkeypatch.setattr(auth_deps.jwks_client, "get_signing_key_from_jwt", lambda token: type("K", (), {"key": "k"})())
    monkeypatch.setattr(
        auth_deps.jwt,
        "decode",
        lambda *a, **kw: {"sub": str(inactive_user["id"]), "aal": "aal2", "amr": [{"method": "password"}, {"method": "totp"}]},
    )
    res_inactive = client.get("/api/audit", headers={"Authorization": "Bearer dummy-token"})
    assert res_inactive.status_code == status.HTTP_403_FORBIDDEN
    assert "inactive" in res_inactive.json()["detail"].lower()


def test_direct_custody_transfer_audit_prevented_in_service(db_session, admin_user):
    from src.audit.service import record_audit

    with pytest.raises(ValueError) as exc_info:
        record_audit(
            db=db_session,
            actor_id=admin_user["id"],
            action="CUSTODY_TRANSFER",
            entity_type="EVIDENCE",
            entity_id=admin_user["id"],
        )

    assert "Direct insertion of CUSTODY_TRANSFER audit events is prohibited" in str(exc_info.value)


def test_audit_log_details_resolve_user_names_safely(
    client, as_user, admin_user, investigator_1, inactive_user, db_session
):
    import io
    import uuid

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "AUDIT-NAMES-001", "title": "Name Resolution"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    as_user(investigator_1)
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-NAMES-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("names.txt", io.BytesIO(b"NAMES"), "text/plain")}
    ev = client.post("/api/evidence", data=form_data, files=files).json()

    # Transfer from investigator_1 -> admin_user so CUSTODY_TRANSFER audit has from_custodian & to_custodian
    t_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(admin_user["id"]),
            "transfer_reason": "Handing over to admin",
        },
    )
    assert t_res.status_code == status.HTTP_201_CREATED

    # Admin sees resolved names for CUSTODY_TRANSFER while raw details & transfer_id remain intact
    as_user(admin_user)
    admin_custody_logs = client.get(f"/api/audit?entity_id={ev['id']}&action=CUSTODY_TRANSFER").json()
    assert admin_custody_logs["total"] == 1
    entry = admin_custody_logs["items"][0]
    assert entry["details"]["from_custodian"] == str(investigator_1["id"])
    assert entry["details"]["to_custodian"] == str(admin_user["id"])
    assert "transfer_id" in entry["details"]
    assert entry["resolved_users"][str(investigator_1["id"])] == investigator_1["full_name"]
    assert entry["resolved_users"][str(admin_user["id"])] == admin_user["full_name"]

    # Investigator sees resolved names on their own custody transfer log without seeing admin-only logs
    as_user(investigator_1)
    inv_logs = client.get(f"/api/audit?entity_id={ev['id']}&action=CUSTODY_TRANSFER").json()
    assert inv_logs["total"] == 1
    assert inv_logs["items"][0]["resolved_users"][str(investigator_1["id"])] == investigator_1["full_name"]
    assert inv_logs["items"][0]["resolved_users"][str(admin_user["id"])] == admin_user["full_name"]

    # Unknown/deleted user UUID and inactive user UUID handled gracefully
    missing_uid = str(uuid.uuid4())
    db_session.add(
        AuditLog(
            actor_id=admin_user["id"],
            action="USER_UPDATED",
            entity_type="USER",
            details={"target_user_id": missing_uid, "user_id": str(inactive_user["id"])},
        )
    )
    db_session.commit()

    as_user(admin_user)
    upd_logs = client.get("/api/audit?action=USER_UPDATED").json()
    assert upd_logs["total"] == 1
    resolved = upd_logs["items"][0]["resolved_users"]
    assert missing_uid not in resolved
    assert resolved[str(inactive_user["id"])] == inactive_user["full_name"]


def test_audit_hash_chain_verification_and_tamper_detection(
    client, as_user, admin_user, investigator_1, db_session
):
    from sqlalchemy.exc import IntegrityError
    from src.audit.service import GENESIS_PREV_HASH, compute_audit_entry_hash

    # 1. Pre-migration legacy unchained record (created earlier, NULL chain fields)
    legacy_ts = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=5)
    legacy_log = AuditLog(
        actor_id=admin_user["id"],
        action="LEGACY_EVENT",
        entity_type="SYSTEM",
        details={"note": "pre-migration"},
        created_at=legacy_ts,
        sequence_number=None,
        prev_hash=None,
        entry_hash=None,
    )
    db_session.add(legacy_log)
    db_session.commit()

    # Uninitialized state when only legacy records exist
    as_user(admin_user)
    uninit = client.get("/api/audit/verify").json()
    assert uninit["status"] == "uninitialized"
    assert uninit["legacy_unchained_count"] == 1
    assert uninit["chained_count"] == 0

    # Investigator is rejected from /api/audit/verify -> 403 Forbidden
    as_user(investigator_1)
    assert client.get("/api/audit/verify").status_code == status.HTTP_403_FORBIDDEN

    # 2. Generate 3 chained events via normal API calls
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "CHAIN-001", "title": "Chain Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Chained note"})

    # Verify sequential numbering & prev_hash linkage
    chained = (
        db_session.query(AuditLog)
        .filter(AuditLog.sequence_number.is_not(None))
        .order_by(AuditLog.sequence_number.asc())
        .all()
    )
    assert [r.sequence_number for r in chained] == [1, 2, 3, 4]
    assert chained[0].prev_hash == GENESIS_PREV_HASH
    assert chained[1].prev_hash == chained[0].entry_hash
    assert chained[2].prev_hash == chained[1].entry_hash
    assert chained[3].prev_hash == chained[2].entry_hash

    # Valid chain passes verification & returns checkpoint
    v_ok = client.get("/api/audit/verify").json()
    assert v_ok["status"] == "valid"
    assert v_ok["legacy_unchained_count"] == 1
    assert v_ok["chained_count"] == 4
    assert v_ok["verified_count"] == 4
    assert v_ok["latest_sequence"] == 4
    assert v_ok["head_hash"] == chained[3].entry_hash
    cp_seq = v_ok["checkpoint"]["sequence_number"]
    cp_hash = v_ok["checkpoint"]["head_hash"]

    # Checkpoint comparison matches
    v_cp_ok = client.get(f"/api/audit/verify?checkpoint_sequence={cp_seq}&checkpoint_hash={cp_hash}").json()
    assert v_cp_ok["status"] == "valid"
    assert v_cp_ok["checkpoint_status"] == "matched"

    # Checkpoint hash mismatch detected
    bad_hash = "f" * 64 if cp_hash != "f" * 64 else "a" * 64
    v_cp_bad = client.get(f"/api/audit/verify?checkpoint_sequence={cp_seq}&checkpoint_hash={bad_hash}").json()
    assert v_cp_bad["status"] == "tampered"
    assert v_cp_bad["checkpoint_status"] == "hash_mismatch"

    # Duplicate sequence_number rejected by UNIQUE constraint (use savepoint so outer test tx stays intact)
    dup_row = AuditLog(
        actor_id=admin_user["id"],
        action="DUP_SEQ",
        entity_type="SYSTEM",
        details={},
        sequence_number=1,
        prev_hash=GENESIS_PREV_HASH,
        entry_hash="a" * 64,
    )
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(dup_row)
            db_session.flush()

    # 3. Tamper detection: modified details on seq #2
    row2 = db_session.query(AuditLog).filter(AuditLog.sequence_number == 2).one()
    orig_details = dict(row2.details)
    row2.details = {**orig_details, "tampered": True}
    db_session.commit()
    v_mod_details = client.get("/api/audit/verify").json()
    assert v_mod_details["status"] == "tampered"
    assert v_mod_details["first_failure"]["sequence_number"] == 2
    assert v_mod_details["first_failure"]["reason"] == "entry_hash_mismatch"
    row2.details = orig_details
    db_session.commit()

    # 4. Tamper detection: modified timestamp on seq #2
    orig_ts = row2.created_at
    row2.created_at = orig_ts + timedelta(seconds=10)
    db_session.commit()
    v_mod_ts = client.get("/api/audit/verify").json()
    assert v_mod_ts["status"] == "tampered"
    assert v_mod_ts["first_failure"]["reason"] == "entry_hash_mismatch"
    row2.created_at = orig_ts
    db_session.commit()

    # 5. Tamper detection: unexpected unchained record AFTER chain boundary
    late_unchained = AuditLog(
        actor_id=admin_user["id"],
        action="SNEAKY_UNCHAINED",
        entity_type="SYSTEM",
        details={},
        created_at=chained[-1].created_at + timedelta(seconds=5),
        sequence_number=None,
        prev_hash=None,
        entry_hash=None,
    )
    db_session.add(late_unchained)
    db_session.commit()
    v_unchained = client.get("/api/audit/verify").json()
    assert v_unchained["status"] == "tampered"
    assert v_unchained["first_failure"]["reason"] == "unexpected_unchained_record"
    db_session.delete(late_unchained)
    db_session.commit()

    # 6. Tamper detection: deleted tail entry detected against trusted checkpoint
    row4 = db_session.query(AuditLog).filter(AuditLog.sequence_number == 4).one()
    db_session.delete(row4)
    db_session.commit()
    v_trunc = client.get(f"/api/audit/verify?checkpoint_sequence={cp_seq}&checkpoint_hash={cp_hash}").json()
    assert v_trunc["status"] == "tampered"
    assert v_trunc["checkpoint_status"] == "truncated_tail"

    # 7. Tamper detection: deleted middle entry (seq #1 deleted, leaving seq #2)
    row1 = db_session.query(AuditLog).filter(AuditLog.sequence_number == 1).one()
    db_session.delete(row1)
    db_session.commit()
    v_gap = client.get("/api/audit/verify").json()
    assert v_gap["status"] == "tampered"
    assert v_gap["first_failure"]["reason"] == "sequence_gap_or_mismatch"


def test_initial_custody_audit_resolves_collector_and_registrant_names(
    client, as_user, admin_user, investigator_1
):
    import io

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "INIT-RES-001", "title": "Init Resolve"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    ev = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-INIT-RES",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("res.txt", io.BytesIO(b"RES"), "text/plain")},
    ).json()

    logs = client.get(f"/api/audit?entity_id={ev['id']}&action=INITIAL_CUSTODY_RECORDED").json()
    assert logs["total"] == 1
    resolved = logs["items"][0]["resolved_users"]
    assert resolved[str(investigator_1["id"])] == investigator_1["full_name"]
    assert resolved[str(admin_user["id"])] == admin_user["full_name"]


def test_audit_chain_metadata_legacy_baseline_detection(
    client, as_user, admin_user, db_session
):
    from src.entities.models import AuditChainMetadata

    # Seed 2 legacy pre-migration records and the recorded baseline = 2
    old_ts = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=2)
    leg1 = AuditLog(actor_id=admin_user["id"], action="LEG_1", entity_type="SYSTEM", details={}, created_at=old_ts)
    leg2 = AuditLog(actor_id=admin_user["id"], action="LEG_2", entity_type="SYSTEM", details={}, created_at=old_ts)
    db_session.add_all([leg1, leg2, AuditChainMetadata(id=1, legacy_unchained_baseline=2)])
    db_session.commit()

    # Create 1 chained entry
    as_user(admin_user)
    client.post("/api/cases", json={"case_number": "BASE-001", "title": "Baseline Case"})

    # Exact baseline match -> valid
    ok = client.get("/api/audit/verify").json()
    assert ok["status"] == "valid"
    assert ok["legacy_unchained_count"] == 2
    assert ok["legacy_unchained_baseline"] == 2

    # Unexpected additional unchained record (even with backdated timestamp!) -> detected!
    sneaky = AuditLog(
        actor_id=admin_user["id"],
        action="BACKDATED_UNCHAINED",
        entity_type="SYSTEM",
        details={},
        created_at=old_ts - timedelta(days=10),
    )
    db_session.add(sneaky)
    db_session.commit()
    inc = client.get("/api/audit/verify").json()
    assert inc["status"] == "tampered"
    assert inc["first_failure"]["reason"] == "unexpected_unchained_record"
    db_session.delete(sneaky)
    db_session.commit()

    # Missing legacy record (legacy count drops below baseline) -> detected!
    db_session.delete(leg2)
    db_session.commit()
    dec = client.get("/api/audit/verify").json()
    assert dec["status"] == "tampered"
    assert dec["first_failure"]["reason"] == "missing_legacy_records"


def test_audit_tampering_all_vectors_and_privileged_rewrite_vs_checkpoint(
    client, as_user, admin_user, investigator_1, db_session
):
    from src.audit.service import GENESIS_PREV_HASH, compute_audit_entry_hash

    # 1. Create 3 chained audit events
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "TAMP-001", "title": "Tamper Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Original note"})

    # Untampered chain returns valid; save external checkpoint at seq #4
    v_init = client.get("/api/audit/verify").json()
    assert v_init["status"] == "valid"
    assert v_init["latest_sequence"] == 4
    cp3_seq = v_init["checkpoint"]["sequence_number"]
    cp3_hash = v_init["checkpoint"]["head_hash"]

    # 2. Append legitimate 5th event -> earlier checkpoint at seq #4 STILL matches
    as_user(investigator_1)
    client.post(f"/api/cases/{case['id']}/notes", json={"content": "Investigator follow-up"})
    # Normal investigator audit viewing remains unaffected; verify endpoint returns 403
    assert client.get("/api/audit").status_code == status.HTTP_200_OK
    assert client.get("/api/audit/verify").status_code == status.HTTP_403_FORBIDDEN

    as_user(admin_user)
    v_after_append = client.get(
        f"/api/audit/verify?checkpoint_sequence={cp3_seq}&checkpoint_hash={cp3_hash}"
    ).json()
    assert v_after_append["status"] == "valid"
    assert v_after_append["latest_sequence"] == 5
    assert v_after_append["checkpoint_status"] == "matched"

    row2 = db_session.query(AuditLog).filter(AuditLog.sequence_number == 2).one()

    # 3. Tamper actor_id without recomputing hash -> detected
    orig_actor = row2.actor_id
    row2.actor_id = investigator_1["id"]
    db_session.commit()
    res_actor = client.get("/api/audit/verify").json()
    assert res_actor["status"] == "tampered"
    assert res_actor["first_failure"]["sequence_number"] == 2
    assert res_actor["first_failure"]["reason"] == "entry_hash_mismatch"
    row2.actor_id = orig_actor
    db_session.commit()

    # 4. Tamper action without recomputing hash -> detected
    orig_action = row2.action
    row2.action = "FORGED_ACTION"
    db_session.commit()
    res_action = client.get("/api/audit/verify").json()
    assert res_action["status"] == "tampered"
    assert res_action["first_failure"]["reason"] == "entry_hash_mismatch"
    row2.action = orig_action
    db_session.commit()

    # 5. Tamper entry_hash directly -> detected
    orig_hash = row2.entry_hash
    row2.entry_hash = "b" * 64 if orig_hash != "b" * 64 else "c" * 64
    db_session.commit()
    res_ehash = client.get("/api/audit/verify").json()
    assert res_ehash["status"] == "tampered"
    assert res_ehash["first_failure"]["reason"] == "entry_hash_mismatch"
    row2.entry_hash = orig_hash
    db_session.commit()

    # 6. Privileged attacker rewrites row2 details AND recomputes entire chain (seq 2..4)
    row2.details = {**dict(row2.details), "rewritten_by_dba": True}
    all_chained = (
        db_session.query(AuditLog)
        .filter(AuditLog.sequence_number.is_not(None))
        .order_by(AuditLog.sequence_number.asc())
        .all()
    )
    prev = GENESIS_PREV_HASH
    for r in all_chained:
        r.prev_hash = prev
        r.entry_hash = compute_audit_entry_hash(
            sequence_number=r.sequence_number,
            prev_hash=r.prev_hash,
            log_id=r.id,
            actor_id=r.actor_id,
            action=r.action,
            entity_type=r.entity_type,
            entity_id=r.entity_id,
            created_at=r.created_at,
            details=r.details,
        )
        prev = r.entry_hash
    db_session.commit()

    # Without external checkpoint, recomputed chain appears internally consistent
    v_no_cp = client.get("/api/audit/verify").json()
    assert v_no_cp["status"] == "valid"

    # With independently saved original checkpoint at seq #3, privileged rewrite IS detected!
    v_with_cp = client.get(
        f"/api/audit/verify?checkpoint_sequence={cp3_seq}&checkpoint_hash={cp3_hash}"
    ).json()
    assert v_with_cp["status"] == "tampered"
    assert v_with_cp["checkpoint_status"] == "hash_mismatch"
    assert v_with_cp["first_failure"]["reason"] == "checkpoint_hash_mismatch"


def test_case_note_added_audit_records_real_note_uuid_atomically(
    client, as_user, admin_user, db_session, monkeypatch
):
    from uuid import UUID
    from src.cases import service as cases_service
    from src.entities.models import CaseNote

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "NOTE-AUD-001", "title": "Note Audit Case"}).json()

    # 1. Add note -> persisted note UUID is recorded in CASE_NOTE_ADDED audit details
    note_res = client.post(f"/api/cases/{case['id']}/notes", json={"content": "Sensitive investigative note"})
    assert note_res.status_code == status.HTTP_201_CREATED
    note_id = note_res.json()["id"]
    UUID(note_id)  # valid UUID

    logs = client.get(f"/api/audit?action=CASE_NOTE_ADDED&entity_id={case['id']}").json()
    assert logs["total"] == 1
    details = logs["items"][0]["details"]
    assert details["note_id"] == note_id
    assert details["note_id"] != "None"
    assert details["case_id"] == case["id"]
    assert "content" not in details

    # 2. Hash chain remains valid
    verify_res = client.get("/api/audit/verify").json()
    assert verify_res["status"] == "valid"

    # 3. Failed audit creation rolls back the case note atomically
    def fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated audit failure")

    monkeypatch.setattr(cases_service, "record_audit", fail_audit)
    with pytest.raises(RuntimeError):
        client.post(f"/api/cases/{case['id']}/notes", json={"content": "Should roll back"})
    assert db_session.query(CaseNote).filter(CaseNote.content == "Should roll back").count() == 0


def _record_dated_audit(db_session, monkeypatch, created_at: datetime, **kwargs):
    from src.audit import service as audit_service

    with monkeypatch.context() as m:
        m.setattr(audit_service, "utc_now", lambda: created_at)
        return audit_service.record_audit(db_session, **kwargs)


def test_unarchived_logs_shown_regardless_of_age_and_admin_archive_flow(
    client, as_user, admin_user, investigator_1, db_session, monkeypatch
):
    from src.entities.models import AuditLogArchive
    from src.audit.service import verify_audit_log_chain

    old_log_1 = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 10, 15, 9, 30, 0),
        actor_id=admin_user["id"],
        action="CASE_CREATED",
        entity_type="CASE",
        details={"tag": "october-15"},
    )
    old_log_2 = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 10, 31, 23, 59, 59),
        actor_id=investigator_1["id"],
        action="EVIDENCE_REGISTERED",
        entity_type="EVIDENCE",
        details={"tag": "october-31-end"},
    )
    boundary_log = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 1, 0, 0, 0),
        actor_id=admin_user["id"],
        action="CASE_UPDATED",
        entity_type="CASE",
        details={"tag": "november-1-start"},
    )
    recent_log = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 12, 5, 14, 0, 0),
        actor_id=admin_user["id"],
        action="USER_LOGIN",
        entity_type="AUTH",
        details={"tag": "december-5"},
    )
    db_session.commit()

    orig_hashes = {
        row.id: (row.entry_hash, row.sequence_number, row.created_at)
        for row in db_session.query(AuditLog).all()
    }

    # Before archiving, all 4 unarchived records appear regardless of age (no 30-day cutoff)
    as_user(admin_user)
    before_res = client.get("/api/audit?limit=50").json()
    assert before_res["total"] == 4

    # Investigator cannot archive
    as_user(investigator_1)
    inv_archive = client.post("/api/audit/archive", json={"cutoff_date": "2026-11-01"})
    assert inv_archive.status_code == status.HTTP_403_FORBIDDEN

    # Admin archives records created before 2026-11-01
    as_user(admin_user)
    arch_res = client.post("/api/audit/archive", json={"cutoff_date": "2026-11-01"})
    assert arch_res.status_code == status.HTTP_200_OK
    arch_data = arch_res.json()
    assert arch_data["archived_count"] == 2
    assert arch_data["audit_event_id"] is not None

    # Main table now hides the 2 archived logs, keeps boundary + recent + new AUDIT_LOGS_ARCHIVED
    after_res = client.get("/api/audit?limit=50").json()
    after_ids = {item["id"] for item in after_res["items"]}
    assert str(old_log_1.id) not in after_ids
    assert str(old_log_2.id) not in after_ids
    assert str(boundary_log.id) in after_ids
    assert str(recent_log.id) in after_ids
    assert str(arch_data["audit_event_id"]) in after_ids
    assert after_res["total"] == 3

    # Original audit_logs rows remain untouched in DB
    for row in db_session.query(AuditLog).all():
        if row.id in orig_hashes:
            assert (row.entry_hash, row.sequence_number, row.created_at) == orig_hashes[row.id]

    # Duplicate archive metadata is prevented on repeat call
    repeat_res = client.post("/api/audit/archive", json={"cutoff_date": "2026-11-01"})
    assert repeat_res.status_code == status.HTTP_200_OK
    assert repeat_res.json()["archived_count"] == 0
    assert db_session.query(AuditLogArchive).count() == 2

    # Full-history integrity verification still checks all 5 records (archived + unarchived)
    verification = verify_audit_log_chain(db_session)
    assert verification["status"] == "valid"
    assert verification["total_records"] == 5


def test_audit_pdf_report_scopes_date_range_and_rbac(
    client, as_user, admin_user, investigator_1, db_session, monkeypatch
):
    from src.reports import service as reports_service

    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 10, 10, 8, 0, 0),
        actor_id=admin_user["id"],
        action="CASE_CREATED",
        entity_type="CASE",
        details={"tag": "arch-oct10"},
    )
    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 10, 20, 15, 0, 0),
        actor_id=investigator_1["id"],
        action="CASE_NOTE_ADDED",
        entity_type="CASE",
        details={"tag": "arch-oct20"},
    )
    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 5, 10, 0, 0),
        actor_id=admin_user["id"],
        action="EVIDENCE_VERIFIED_STORED",
        entity_type="EVIDENCE",
        details={"tag": "recent-nov05"},
    )
    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 10, 23, 59, 59),
        actor_id=admin_user["id"],
        action="USER_LOGIN",
        entity_type="AUTH",
        details={"tag": "recent-nov10-end"},
    )
    db_session.commit()

    # Archive October records
    as_user(admin_user)
    assert client.post("/api/audit/archive", json={"cutoff_date": "2026-11-01"}).json()["archived_count"] == 2

    # Investigator cannot generate system-wide audit report
    as_user(investigator_1)
    inv_rep = client.post(
        "/api/audit/report/pdf",
        json={"include_recent": True, "include_archived": False, "use_date_range": False},
    )
    assert inv_rep.status_code == status.HTTP_403_FORBIDDEN

    as_user(admin_user)

    # Validation: neither scope selected
    bad_scope = client.post(
        "/api/audit/report/pdf",
        json={"include_recent": False, "include_archived": False, "use_date_range": False},
    )
    assert bad_scope.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

    # Validation: custom date range missing dates or inverted
    bad_dates = client.post(
        "/api/audit/report/pdf",
        json={
            "include_recent": True,
            "include_archived": False,
            "use_date_range": True,
            "start_date": "2026-11-10",
            "end_date": "2026-11-01",
        },
    )
    assert bad_dates.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

    # 1. Archived-only scope -> 2 records
    arch_pdf = client.post(
        "/api/audit/report/pdf",
        json={"include_recent": False, "include_archived": True, "use_date_range": False},
    )
    assert arch_pdf.status_code == status.HTTP_200_OK
    assert arch_pdf.headers["content-type"] == "application/pdf"
    assert arch_pdf.content.startswith(b"%PDF-")

    # 2. Recent-only + inclusive date range (2026-11-05 to 2026-11-10) -> 2 records
    recent_range_pdf = client.post(
        "/api/audit/report/pdf",
        json={
            "include_recent": True,
            "include_archived": False,
            "use_date_range": True,
            "start_date": "2026-11-05",
            "end_date": "2026-11-10",
        },
    )
    assert recent_range_pdf.status_code == status.HTTP_200_OK
    assert recent_range_pdf.content.startswith(b"%PDF-")

    # 3. Combined scope (Recent + Archived) -> includes archived + recent + audit events
    combined_pdf = client.post(
        "/api/audit/report/pdf",
        json={"include_recent": True, "include_archived": True, "use_date_range": False},
    )
    assert combined_pdf.status_code == status.HTTP_200_OK
    assert combined_pdf.content.startswith(b"%PDF-")

    # 4. Graceful empty result PDF
    empty_pdf = client.post(
        "/api/audit/report/pdf",
        json={
            "include_recent": True,
            "include_archived": False,
            "use_date_range": True,
            "start_date": "2025-01-01",
            "end_date": "2025-01-02",
        },
    )
    assert empty_pdf.status_code == status.HTTP_200_OK
    assert empty_pdf.content.startswith(b"%PDF-")

    # Verify AUDIT_REPORT_GENERATED audit events logged with accurate exported_count (no silent truncation)
    rep_logs = client.get("/api/audit?action=AUDIT_REPORT_GENERATED&sort_order=asc").json()
    assert rep_logs["total"] == 4
    counts = [item["details"]["exported_count"] for item in rep_logs["items"]]
    assert counts == [2, 2, 7, 0]

    # 5. Exceeding MAX_AUDIT_REPORT_RECORDS rejects cleanly instead of silently truncating
    monkeypatch.setattr(reports_service, "MAX_AUDIT_REPORT_RECORDS", 2)
    over_limit = client.post(
        "/api/audit/report/pdf",
        json={"include_recent": True, "include_archived": True, "use_date_range": False},
    )
    assert over_limit.status_code == status.HTTP_400_BAD_REQUEST
    assert "exceeds the maximum limit" in over_limit.json()["detail"]


def test_audit_server_side_pagination_over_200_records(client, as_user, admin_user, db_session, monkeypatch):
    base_time = datetime(2026, 12, 1, 0, 0, 0)
    for i in range(225):
        _record_dated_audit(
            db_session,
            monkeypatch,
            base_time + timedelta(minutes=i),
            actor_id=admin_user["id"],
            action="CASE_UPDATED",
            entity_type="CASE",
            details={"seq_index": i},
        )
    db_session.commit()

    as_user(admin_user)
    page1 = client.get("/api/audit?skip=0&limit=10&sort_order=desc").json()
    page2 = client.get("/api/audit?skip=10&limit=10&sort_order=desc").json()
    last_page = client.get("/api/audit?skip=220&limit=10&sort_order=desc").json()
    asc_page1 = client.get("/api/audit?skip=0&limit=5&sort_order=asc").json()

    assert page1["total"] == 225
    assert len(page1["items"]) == 10
    assert len(page2["items"]) == 10
    assert len(last_page["items"]) == 5

    assert page1["items"][0]["details"]["seq_index"] == 224
    assert page1["items"][-1]["details"]["seq_index"] == 215
    assert page2["items"][0]["details"]["seq_index"] == 214
    assert last_page["items"][-1]["details"]["seq_index"] == 0
    assert [item["details"]["seq_index"] for item in asc_page1["items"]] == [0, 1, 2, 3, 4]

    verify_res = client.get("/api/audit/verify").json()
    assert verify_res["status"] == "valid"
    assert verify_res["total_records"] == 225


def test_audit_search_category_and_investigator_scoping(
    client, as_user, admin_user, investigator_1, investigator_2, db_session, monkeypatch
):
    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 12, 2, 10, 0, 0),
        actor_id=admin_user["id"],
        action="USER_LOGIN",
        entity_type="AUTH",
        details={"note": "alpha-login"},
    )
    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 12, 3, 10, 0, 0),
        actor_id=investigator_1["id"],
        action="EVIDENCE_REGISTERED",
        entity_type="EVIDENCE",
        details={"filename": "disk_image_bravo.dd"},
    )
    _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 12, 4, 10, 0, 0),
        actor_id=investigator_2["id"],
        action="CASE_NOTE_ADDED",
        entity_type="CASE",
        details={"secret": "inv2-only"},
    )
    db_session.commit()

    as_user(admin_user)
    assert client.get("/api/audit?category=security").json()["total"] == 1
    assert client.get("/api/audit?search=User%20Signed%20In").json()["total"] == 1
    assert client.get("/api/audit?category=evidence&search=bravo").json()["total"] == 1

    # Investigator sees only personal unarchived records
    as_user(investigator_1)
    inv_res = client.get("/api/audit").json()
    assert inv_res["total"] == 1
    assert inv_res["items"][0]["actor_id"] == str(investigator_1["id"])
    assert client.get("/api/audit?search=inv2-only").json()["total"] == 0
    assert client.get(f"/api/audit?actor_id={admin_user['id']}").status_code == status.HTTP_403_FORBIDDEN


def test_incremental_archive_cutoffs_preserve_existing_metadata(
    client, as_user, admin_user, db_session, monkeypatch
):
    from src.entities.models import AuditLogArchive

    nov_12 = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 12, 23, 59, 59),
        actor_id=admin_user["id"],
        action="CASE_CREATED",
        entity_type="CASE",
        details={"day": "nov-12"},
    )
    nov_13 = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 13, 0, 0, 0),
        actor_id=admin_user["id"],
        action="CASE_UPDATED",
        entity_type="CASE",
        details={"day": "nov-13"},
    )
    nov_28 = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 28, 18, 30, 0),
        actor_id=admin_user["id"],
        action="CASE_NOTE_ADDED",
        entity_type="CASE",
        details={"day": "nov-28"},
    )
    nov_29 = _record_dated_audit(
        db_session,
        monkeypatch,
        datetime(2026, 11, 29, 0, 0, 0),
        actor_id=admin_user["id"],
        action="USER_LOGIN",
        entity_type="AUTH",
        details={"day": "nov-29"},
    )
    db_session.commit()

    as_user(admin_user)

    # 1. Archive before Nov 13 -> archives only Nov 12 (count = 1)
    first_res = client.post("/api/audit/archive", json={"cutoff_date": "2026-11-13"})
    assert first_res.status_code == status.HTTP_200_OK
    assert first_res.json()["archived_count"] == 1

    nov_12_meta = db_session.get(AuditLogArchive, nov_12.id)
    assert nov_12_meta is not None
    orig_meta_snapshot = (nov_12_meta.archived_at, nov_12_meta.cutoff_at, nov_12_meta.archived_by)

    # 2. Later archive before Nov 29 -> archives only Nov 13 & Nov 28 (count = 2)
    second_res = client.post("/api/audit/archive", json={"cutoff_date": "2026-11-29"})
    assert second_res.status_code == status.HTTP_200_OK
    assert second_res.json()["archived_count"] == 2

    # Previously archived metadata for Nov 12 remains untouched; total archived = 3
    db_session.refresh(nov_12_meta)
    assert (nov_12_meta.archived_at, nov_12_meta.cutoff_at, nov_12_meta.archived_by) == orig_meta_snapshot
    assert db_session.query(AuditLogArchive).count() == 3

    # Nov 29 + the 2 AUDIT_LOGS_ARCHIVED events remain unarchived in main table
    active_ids = {item["id"] for item in client.get("/api/audit?limit=50").json()["items"]}
    assert str(nov_12.id) not in active_ids
    assert str(nov_13.id) not in active_ids
    assert str(nov_28.id) not in active_ids
    assert str(nov_29.id) in active_ids
    assert len(active_ids) == 3
