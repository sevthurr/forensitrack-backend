from fastapi import status


def test_audit_logging_and_admin_retrieval(client, as_user, admin_user):
    as_user(admin_user)
    # Perform audited actions: Case creation
    client.post("/api/cases", json={"case_number": "AUDIT-001", "title": "Audited Case"})

    # Admin retrieves audit logs
    res = client.get("/api/audit")
    assert res.status_code == status.HTTP_200_OK
    data = res.json()
    assert data["total"] >= 1
    actions = [item["action"] for item in data["items"]]
    assert "CASE_CREATED" in actions

    # Filtering by action
    res_filtered = client.get("/api/audit?action=CASE_CREATED")
    assert res_filtered.status_code == status.HTTP_200_OK
    for item in res_filtered.json()["items"]:
        assert item["action"] == "CASE_CREATED"


def test_investigator_denied_audit_logs(client, as_user, investigator_1):
    as_user(investigator_1)
    res = client.get("/api/audit")
    assert res.status_code == status.HTTP_403_FORBIDDEN


def test_direct_custody_transfer_audit_prevented_in_service(db_session, admin_user):
    import pytest
    from src.audit.service import record_audit

    # Direct unauthorized call to record_audit with CUSTODY_TRANSFER must be rejected
    with pytest.raises(ValueError) as exc_info:
        record_audit(
            db=db_session,
            actor_id=admin_user["id"],
            action="CUSTODY_TRANSFER",
            entity_type="EVIDENCE",
            entity_id=admin_user["id"],
        )

    assert "Direct insertion of CUSTODY_TRANSFER audit events is prohibited" in str(exc_info.value)
