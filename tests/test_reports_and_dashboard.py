import io
from datetime import datetime, timezone
from fastapi import status


def test_pdf_report_generation(client, as_user, admin_user, investigator_1, investigator_2):
    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "REPORT-001", "title": "Report Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # Register evidence
    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-REP-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("report_ev.txt", io.BytesIO(b"DATA FOR PDF REPORT"), "text/plain")}
    client.post("/api/evidence", data=form_data, files=files)

    # 1. Admin generates PDF
    admin_rep = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert admin_rep.status_code == status.HTTP_200_OK
    assert admin_rep.headers["content-type"] == "application/pdf"
    assert admin_rep.content.startswith(b"%PDF")
    assert len(admin_rep.content) > 1000

    # 2. Assigned investigator generates PDF -> 200 OK
    as_user(investigator_1)
    inv_rep = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert inv_rep.status_code == status.HTTP_200_OK
    assert inv_rep.content.startswith(b"%PDF")

    # 3. Unassigned investigator generates PDF -> 404 Not Found
    as_user(investigator_2)
    unauth_rep = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert unauth_rep.status_code == status.HTTP_404_NOT_FOUND


def test_dashboard_statistics(client, as_user, admin_user, investigator_1):
    as_user(admin_user)
    # Setup cases
    case1 = client.post("/api/cases", json={"case_number": "DASH-001", "title": "Dash Case 1"}).json()
    case2 = client.post("/api/cases", json={"case_number": "DASH-002", "title": "Dash Case 2"}).json()
    client.patch(f"/api/cases/{case2['id']}/status", json={"status": "in_progress"})

    # Assign investigator_1 to case1 only
    client.post(f"/api/cases/{case1['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # Register evidence for case1 and case2
    for c, ev_num, ftype in [(case1, "DASH-EV-1", "image/png"), (case2, "DASH-EV-2", "text/plain")]:
        form_data = {
            "case_id": c["id"],
            "evidence_number": ev_num,
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }
        files = {"file": ("file.bin", io.BytesIO(b"DASH EVIDENCE DATA"), ftype)}
        client.post("/api/evidence", data=form_data, files=files)

    # 1. Admin Dashboard Stats -> System wide
    admin_dash = client.get("/api/dashboard/stats").json()
    assert admin_dash["total_cases"] >= 2
    assert admin_dash["total_evidence"] >= 2
    assert any(s["status"] == "in_progress" for s in admin_dash["cases_by_status"])
    assert any(e["file_type"] == "image/png" for e in admin_dash["evidence_by_type"])
    assert len(admin_dash["recent_activity"]) >= 1

    # 2. Investigator Dashboard Stats -> Scoped to case1 only
    as_user(investigator_1)
    inv_dash = client.get("/api/dashboard/stats").json()
    assert inv_dash["total_cases"] == 1
    assert inv_dash["total_evidence"] == 1
    assert inv_dash["open_cases"] == 1
    assert inv_dash["in_progress_cases"] == 0
