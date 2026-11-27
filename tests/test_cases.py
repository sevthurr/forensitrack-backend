import uuid
from fastapi import status


def test_create_case_admin(admin_client):
    case_payload = {
        "case_number": "CASE-2026-001",
        "title": "Corporate Espionage Investigation",
        "description": "Suspected exfiltration of intellectual property.",
    }
    res = admin_client.post("/api/cases", json=case_payload)
    assert res.status_code == status.HTTP_201_CREATED
    data = res.json()
    assert data["case_number"] == "CASE-2026-001"
    assert data["title"] == "Corporate Espionage Investigation"
    assert data["status"] == "open"


def test_duplicate_case_number(admin_client):
    case_payload = {
        "case_number": "CASE-DUP-001",
        "title": "Initial Case",
    }
    res1 = admin_client.post("/api/cases", json=case_payload)
    assert res1.status_code == status.HTTP_201_CREATED

    res2 = admin_client.post("/api/cases", json=case_payload)
    assert res2.status_code == status.HTTP_409_CONFLICT


def test_investigator_cannot_create_case(investigator_client):
    res = investigator_client.post("/api/cases", json={"case_number": "CASE-INV-001", "title": "Test"})
    assert res.status_code == status.HTTP_403_FORBIDDEN


def test_case_scoping_and_assignments(client, as_user, admin_user, investigator_1, investigator_2):
    # Admin creates two cases
    as_user(admin_user)
    case1 = client.post("/api/cases", json={"case_number": "SCOPE-001", "title": "Assigned Case"}).json()
    case2 = client.post("/api/cases", json={"case_number": "SCOPE-002", "title": "Unassigned Case"}).json()

    # Assign investigator_1 to case1
    assign_res = client.post(
        f"/api/cases/{case1['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )
    assert assign_res.status_code == status.HTTP_201_CREATED

    # Investigator 1 lists cases -> sees only case1
    as_user(investigator_1)
    inv_list = client.get("/api/cases").json()
    inv_case_ids = [c["id"] for c in inv_list["items"]]
    assert case1["id"] in inv_case_ids
    assert case2["id"] not in inv_case_ids

    # Investigator 2 lists cases -> sees 0 cases
    as_user(investigator_2)
    inv2_list = client.get("/api/cases").json()
    assert len(inv2_list["items"]) == 0

    # Investigator 2 tries to access case1 -> 404 (does not leak existence)
    res_unauth = client.get(f"/api/cases/{case1['id']}")
    assert res_unauth.status_code == status.HTTP_404_NOT_FOUND

    # Investigator 1 accesses case1 -> 200 OK
    as_user(investigator_1)
    res_auth = client.get(f"/api/cases/{case1['id']}")
    assert res_auth.status_code == status.HTTP_200_OK


def test_case_updates_and_status(client, as_user, admin_user, investigator_1):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "UPDATE-001", "title": "Original Title"}).json()

    # Admin updates title and description
    patch_res = client.patch(
        f"/api/cases/{case['id']}",
        json={"title": "Updated Title", "description": "New description"},
    )
    assert patch_res.status_code == status.HTTP_200_OK
    assert patch_res.json()["title"] == "Updated Title"

    # Admin updates status to in_progress and then closed
    st_res = client.patch(f"/api/cases/{case['id']}/status", json={"status": "in_progress"})
    assert st_res.status_code == status.HTTP_200_OK
    assert st_res.json()["status"] == "in_progress"

    # Investigator cannot update case or status
    as_user(investigator_1)
    inv_patch = client.patch(f"/api/cases/{case['id']}", json={"title": "Hacked"})
    assert inv_patch.status_code == status.HTTP_403_FORBIDDEN

    inv_st = client.patch(f"/api/cases/{case['id']}/status", json={"status": "closed"})
    assert inv_st.status_code == status.HTTP_403_FORBIDDEN


def test_case_unassign_investigator(admin_client, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "UNASSIGN-001", "title": "Unassign Test"}).json()

    # Assign
    admin_client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )

    # Unassign
    del_res = admin_client.delete(f"/api/cases/{case['id']}/assignments/{investigator_1['id']}")
    assert del_res.status_code == status.HTTP_204_NO_CONTENT

    # Assignments list should now be empty
    list_res = admin_client.get(f"/api/cases/{case['id']}/assignments")
    assert len(list_res.json()) == 0


def test_case_notes_flow(client, as_user, admin_user, investigator_1):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "NOTES-001", "title": "Notes Test"}).json()

    # Assign investigator
    client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )

    # Investigator adds note
    as_user(investigator_1)
    note_res = client.post(
        f"/api/cases/{case['id']}/notes",
        json={"content": "Initial physical inspection of hardware completed."},
    )
    assert note_res.status_code == status.HTTP_201_CREATED
    note = note_res.json()
    assert "Initial physical inspection" in note["content"]

    # List notes
    notes_list = client.get(f"/api/cases/{case['id']}/notes").json()
    assert len(notes_list) == 1
    assert notes_list[0]["id"] == note["id"]

    # Retrieve single note
    single_res = client.get(f"/api/cases/notes/{note['id']}")
    assert single_res.status_code == status.HTTP_200_OK
    assert single_res.json()["id"] == note["id"]


def test_invalid_case_id(admin_client):
    random_id = uuid.uuid4()
    res = admin_client.get(f"/api/cases/{random_id}")
    assert res.status_code == status.HTTP_404_NOT_FOUND


def test_closed_case_restrictions_and_reopen_lifecycle(
    client, as_user, admin_user, investigator_1, investigator_2
):
    import io
    from datetime import datetime, timezone

    # 1. Create open case, assign investigator_1, register 1 evidence item
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "CLOSE-001", "title": "Close Lifecycle Case"}).json()
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    ).status_code == status.HTTP_201_CREATED

    ev = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-CLOSE-1",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("ev.txt", io.BytesIO(b"CLOSED CASE DATA"), "text/plain")},
    ).json()

    # 2. Admin closes the case
    close_res = client.patch(f"/api/cases/{case['id']}/status", json={"status": "closed"})
    assert close_res.status_code == status.HTTP_200_OK
    assert close_res.json()["status"] == "closed"

    # 3. Prohibited ordinary mutations on closed case -> 400 Bad Request
    # 3a. Edit case info
    edit_res = client.patch(f"/api/cases/{case['id']}", json={"title": "Edited While Closed"})
    assert edit_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in edit_res.json()["detail"]

    # 3b. Assign / unassign investigator
    assign_res = client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_2["id"])},
    )
    assert assign_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in assign_res.json()["detail"]

    unassign_res = client.delete(f"/api/cases/{case['id']}/assignments/{investigator_1['id']}")
    assert unassign_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in unassign_res.json()["detail"]

    # 3c. Add case note (both Admin and assigned Investigator)
    note_admin = client.post(f"/api/cases/{case['id']}/notes", json={"content": "Blocked admin note"})
    assert note_admin.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in note_admin.json()["detail"]

    as_user(investigator_1)
    note_inv = client.post(f"/api/cases/{case['id']}/notes", json={"content": "Blocked inv note"})
    assert note_inv.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in note_inv.json()["detail"]

    # 3d. Register new evidence
    reg_res = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-CLOSE-2",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("ev2.txt", io.BytesIO(b"BLOCKED"), "text/plain")},
    )
    assert reg_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in reg_res.json()["detail"]

    # 3e. Ordinary custody transfer
    xfer_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(admin_user["id"]),
            "transfer_reason": "Blocked transfer while closed",
        },
    )
    assert xfer_res.status_code == status.HTTP_400_BAD_REQUEST
    assert "Case is closed" in xfer_res.json()["detail"]

    # 4. Permitted read-only, verification, download, and PDF report operations still succeed on closed case
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_200_OK
    assert client.get(f"/api/evidence/{ev['id']}").status_code == status.HTTP_200_OK
    assert client.get(f"/api/custody/cases/{case['id']}").status_code == status.HTTP_200_OK
    assert client.post(f"/api/evidence/{ev['id']}/verify-stored").status_code == status.HTTP_200_OK
    assert client.get(f"/api/evidence/{ev['id']}/download").status_code == status.HTTP_200_OK
    assert client.get(f"/api/reports/cases/{case['id']}/pdf").status_code == status.HTTP_200_OK

    # Investigator cannot reopen a closed case -> 403
    assert client.patch(f"/api/cases/{case['id']}/status", json={"status": "in_progress"}).status_code == status.HTTP_403_FORBIDDEN

    # 5. Admin reopens case -> mutations work again
    as_user(admin_user)
    reopen_res = client.patch(f"/api/cases/{case['id']}/status", json={"status": "in_progress"})
    assert reopen_res.status_code == status.HTTP_200_OK
    assert reopen_res.json()["status"] == "in_progress"

    assert client.patch(f"/api/cases/{case['id']}", json={"title": "Reopened Title"}).status_code == status.HTTP_200_OK
    assert client.post(f"/api/cases/{case['id']}/notes", json={"content": "Note after reopen"}).status_code == status.HTTP_201_CREATED
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_2["id"])},
    ).status_code == status.HTTP_201_CREATED
    assert client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Transfer after reopen",
        },
    ).status_code == status.HTTP_201_CREATED


def test_auto_transition_on_first_evidence_and_no_duplicate_audit(
    client, as_user, admin_user, investigator_1, monkeypatch
):
    from src.evidence import storage as storage_mod

    stored: dict[tuple[str, str], bytes] = {}
    monkeypatch.setattr(
        storage_mod.storage_service,
        "upload_file",
        lambda storage_path, file_bytes, mime_type=None, bucket_name=None, **kw: stored.__setitem__((bucket_name or storage_mod.storage_service.bucket, storage_path), file_bytes) or storage_path,
    )
    monkeypatch.setattr(
        storage_mod.storage_service,
        "download_file",
        lambda storage_path, bucket_name=None, **kw: stored[(bucket_name or storage_mod.storage_service.bucket, storage_path)],
    )
    monkeypatch.setattr(
        storage_mod.storage_service,
        "delete_file",
        lambda storage_path, bucket_name=None, **kw: stored.pop((bucket_name or storage_mod.storage_service.bucket, storage_path), None),
    )

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "AUTO-EV-001", "title": "Auto Ev Case"}).json()
    assert case["status"] == "open"

    # Assigning investigator and editing case details must NOT transition from open
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    ).status_code == status.HTTP_201_CREATED
    assert client.patch(f"/api/cases/{case['id']}", json={"title": "Auto Ev Case Edited"}).status_code == status.HTTP_200_OK
    assert client.get(f"/api/cases/{case['id']}").json()["status"] == "open"

    # Failed evidence registration (missing file / bad payload) must keep case open
    as_user(investigator_1)
    bad_ev = client.post(
        "/api/evidence",
        data={"case_id": case["id"], "evidence_number": "EV-FAIL-001", "title": "Bad"},
    )
    assert bad_ev.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert client.get(f"/api/cases/{case['id']}").json()["status"] == "open"

    # First valid evidence registration transitions case to in_progress
    from datetime import datetime, timezone
    ev1 = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-AUTO-001",
            "title": "First Evidence",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("first.txt", b"first evidence bytes", "text/plain")},
    )
    assert ev1.status_code == status.HTTP_201_CREATED
    assert client.get(f"/api/cases/{case['id']}").json()["status"] == "in_progress"

    # Second evidence & note must NOT emit duplicate CASE_STATUS_CHANGED audit logs
    ev2 = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-AUTO-002",
            "title": "Second Evidence",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("second.txt", b"second evidence bytes", "text/plain")},
    )
    assert ev2.status_code == status.HTTP_201_CREATED
    assert client.post(f"/api/cases/{case['id']}/notes", json={"content": "Follow-up note"}).status_code == status.HTTP_201_CREATED

    as_user(admin_user)
    audits = client.get("/api/audit?action=CASE_STATUS_CHANGED&limit=100").json()["items"]
    case_status_audits = [a for a in audits if a["entity_id"] == case["id"]]
    assert len(case_status_audits) == 1
    assert case_status_audits[0]["details"]["old_status"] == "open"
    assert case_status_audits[0]["details"]["new_status"] == "in_progress"
    assert case_status_audits[0]["details"]["trigger"] == "evidence_registered"


def test_auto_transition_on_first_note_and_manual_open_restrictions(
    client, as_user, admin_user, investigator_1
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "AUTO-NOTE-001", "title": "Auto Note Case"}).json()
    assert case["status"] == "open"
    client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )

    # Investigator cannot manually change status anymore
    as_user(investigator_1)
    assert client.patch(
        f"/api/cases/{case['id']}/status",
        json={"status": "in_progress"},
    ).status_code == status.HTTP_403_FORBIDDEN

    # Failed empty note must keep case open
    assert client.post(f"/api/cases/{case['id']}/notes", json={"content": ""}).status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert client.get(f"/api/cases/{case['id']}").json()["status"] == "open"

    # First valid note transitions case to in_progress
    note_res = client.post(f"/api/cases/{case['id']}/notes", json={"content": "Initial investigative note"})
    assert note_res.status_code == status.HTTP_201_CREATED
    assert client.get(f"/api/cases/{case['id']}").json()["status"] == "in_progress"

    # Second note must NOT emit duplicate CASE_STATUS_CHANGED
    assert client.post(f"/api/cases/{case['id']}/notes", json={"content": "Second note"}).status_code == status.HTTP_201_CREATED

    as_user(admin_user)
    # Manual in_progress -> open is rejected
    revert_res = client.patch(f"/api/cases/{case['id']}/status", json={"status": "open"})
    assert revert_res.status_code == status.HTTP_400_BAD_REQUEST

    # Close and verify closed -> open is also rejected
    assert client.patch(f"/api/cases/{case['id']}/status", json={"status": "closed"}).status_code == status.HTTP_200_OK
    reopen_open_res = client.patch(f"/api/cases/{case['id']}/status", json={"status": "open"})
    assert reopen_open_res.status_code == status.HTTP_400_BAD_REQUEST

    audits = client.get("/api/audit?action=CASE_STATUS_CHANGED&limit=100").json()["items"]
    case_status_audits = [a for a in audits if a["entity_id"] == case["id"]]
    assert [
        (a["details"]["old_status"], a["details"]["new_status"])
        for a in reversed(case_status_audits)
    ] == [("open", "in_progress"), ("in_progress", "closed")]
    assert case_status_audits[-1]["details"]["trigger"] == "case_note_added"


def test_multiple_investigators_per_case_and_access(
    client, as_user, admin_user, investigator_1, investigator_2
):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "MULTI-INV-001", "title": "Multi Investigator Case"}).json()

    # Assign two investigators to the same case
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    ).status_code == status.HTTP_201_CREATED
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_2["id"])},
    ).status_code == status.HTTP_201_CREATED

    # Duplicate assignment rejected -> 409
    dup = client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    )
    assert dup.status_code == status.HTTP_409_CONFLICT

    # Both GET /api/cases and GET /api/cases/{id} return both assigned investigators
    list_item = next(c for c in client.get("/api/cases").json()["items"] if c["id"] == case["id"])
    assert {a["investigator_id"] for a in list_item["assigned_investigators"]} == {
        str(investigator_1["id"]),
        str(investigator_2["id"]),
    }
    detail = client.get(f"/api/cases/{case['id']}").json()
    assert len(detail["assigned_investigators"]) == 2

    # Both investigators can access the case
    as_user(investigator_1)
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_200_OK
    as_user(investigator_2)
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_200_OK

    # Admin unassigns investigator_2 -> investigator_2 loses access, investigator_1 keeps access
    as_user(admin_user)
    assert client.delete(f"/api/cases/{case['id']}/assignments/{investigator_2['id']}").status_code == status.HTTP_204_NO_CONTENT
    as_user(investigator_2)
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_404_NOT_FOUND
    as_user(investigator_1)
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_200_OK

    # Closed case still blocks assignment changes
    as_user(admin_user)
    assert client.patch(f"/api/cases/{case['id']}/status", json={"status": "closed"}).status_code == status.HTTP_200_OK
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_2["id"])},
    ).status_code == status.HTTP_400_BAD_REQUEST


def test_unassigned_collector_intake_and_case_based_access(
    client, as_user, admin_user, investigator_1, investigator_2, inactive_user, monkeypatch
):
    from datetime import datetime, timezone
    from src.evidence import storage as storage_mod

    stored: dict[tuple[str, str], bytes] = {}
    monkeypatch.setattr(
        storage_mod.storage_service,
        "upload_file",
        lambda storage_path, file_bytes, mime_type=None, bucket_name=None, **kw: stored.__setitem__((bucket_name or storage_mod.storage_service.bucket, storage_path), file_bytes) or storage_path,
    )
    monkeypatch.setattr(
        storage_mod.storage_service,
        "download_file",
        lambda storage_path, bucket_name=None, **kw: stored[(bucket_name or storage_mod.storage_service.bucket, storage_path)],
    )
    monkeypatch.setattr(
        storage_mod.storage_service,
        "delete_file",
        lambda storage_path, bucket_name=None, **kw: stored.pop((bucket_name or storage_mod.storage_service.bucket, storage_path), None),
    )

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "COLL-CUST-001", "title": "Collector Intake Case"}).json()
    # Assign ONLY investigator_1; investigator_2 remains unassigned
    assert client.post(
        f"/api/cases/{case['id']}/assignments",
        json={"investigator_id": str(investigator_1["id"])},
    ).status_code == status.HTTP_201_CREATED

    # Unassigned investigator_2 cannot register evidence themselves
    as_user(investigator_2)
    unauth_reg = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-CC-UNAUTH",
            "collected_by": str(investigator_2["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("unauth.txt", b"unauth", "text/plain")},
    )
    assert unauth_reg.status_code == status.HTTP_404_NOT_FOUND

    # Inactive collector is rejected -> 400
    as_user(admin_user)
    inactive_coll = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-CC-INACT",
            "collected_by": str(inactive_user["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        },
        files={"file": ("inactive.txt", b"inactive", "text/plain")},
    )
    assert inactive_coll.status_code == status.HTTP_400_BAD_REQUEST

    # Admin registers evidence with unassigned investigator_2 as Collector -> accepted!
    # Initial custodian & current_custodian at intake is the registering Admin.
    ev_res = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-CC-001",
            "collected_by": str(investigator_2["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "source_description": "Field laptop",
        },
        files={"file": ("laptop.txt", b"laptop evidence bytes", "text/plain")},
    )
    assert ev_res.status_code == status.HTTP_201_CREATED
    ev = ev_res.json()
    assert ev["collected_by"] == str(investigator_2["id"])
    assert ev["initial_custodian"] == str(admin_user["id"])
    assert ev["current_custodian"] == str(admin_user["id"])
    assert ev["registered_by"] == str(admin_user["id"])

    # Collector status alone does NOT grant investigator_2 access to the case or evidence
    as_user(investigator_2)
    assert client.get(f"/api/cases/{case['id']}").status_code == status.HTTP_404_NOT_FOUND
    assert client.get(f"/api/evidence/{ev['id']}").status_code == status.HTTP_404_NOT_FOUND

    # Assigned investigator_1 CAN access, preview, download, and verify evidence even though Admin is current_custodian
    as_user(investigator_1)
    assert client.get(f"/api/evidence/{ev['id']}").status_code == status.HTTP_200_OK
    assert client.get(f"/api/evidence/{ev['id']}/download").status_code == status.HTTP_200_OK
    assert client.post(f"/api/evidence/{ev['id']}/verify-stored").status_code == status.HTTP_200_OK

    # Persisted INITIAL_CUSTODY record has from_custodian=None and to_custodian=admin_user
    cust_history = client.get(f"/api/custody/evidence/{ev['id']}").json()
    assert len(cust_history) == 1
    assert cust_history[0]["event_type"] == "INITIAL_CUSTODY"
    assert cust_history[0]["from_custodian"] is None
    assert cust_history[0]["to_custodian"] == str(admin_user["id"])

    # Authorized custody transfer from admin_user -> investigator_1 preserves Collector & Initial Custodian
    as_user(admin_user)
    xfer_res = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev["id"],
            "to_custodian": str(investigator_1["id"]),
            "transfer_reason": "Assigned investigator examination",
        },
    )
    assert xfer_res.status_code == status.HTTP_201_CREATED
    ev_after = client.get(f"/api/evidence/{ev['id']}").json()
    assert ev_after["collected_by"] == str(investigator_2["id"])
    assert ev_after["initial_custodian"] == str(admin_user["id"])
    assert ev_after["current_custodian"] == str(investigator_1["id"])

    # PDF report succeeds
    pdf_res = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert pdf_res.status_code == status.HTTP_200_OK
    assert pdf_res.content.startswith(b"%PDF")
