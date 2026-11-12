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
