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


def test_pdf_report_layout_pagination_long_text_legacy_and_notes(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    import uuid
    from src.entities.models import Evidence, CustodyTransfer

    as_user(admin_user)
    case = client.post(
        "/api/cases",
        json={
            "case_number": "FT-2026-002",
            "title": "Long Multi-Page & Legacy Custody Report Test",
            "description": "Tests pagination, long filenames, SHA-256 wrapping, initial custody, transfers, legacy fallback, and notes.",
        },
    ).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    # Register 4 evidence items (including long filename) to trigger multi-page pagination
    ev_ids = []
    for i in range(4):
        fname = (
            "very_long_forensic_disk_image_export_with_special_chars_and_timestamps_2026_11_24_final_v2.tar.gz"
            if i == 0
            else f"evidence_item_{i}.bin"
        )
        res = client.post(
            "/api/evidence",
            data={
                "case_id": case["id"],
                "evidence_number": f"EV-00{i+1}",
                "collected_by": str(investigator_1["id"]),
                "collected_at": datetime.now(timezone.utc).isoformat(),
            },
            files={"file": (fname, io.BytesIO(f"CONTENT-{i}".encode()), "application/octet-stream")},
        )
        assert res.status_code == status.HTTP_201_CREATED
        ev_ids.append(res.json()["id"])

    # Transfer EV-004 from investigator_1 to investigator_2
    as_user(admin_user)
    xfer = client.post(
        "/api/custody/transfer",
        json={
            "evidence_id": ev_ids[3],
            "to_custodian": str(investigator_2["id"]),
            "transfer_reason": "Secondary forensic review",
        },
    )
    assert xfer.status_code == status.HTTP_201_CREATED

    # Add a legacy evidence item with no INITIAL_CUSTODY row
    legacy_ev = Evidence(
        id=uuid.uuid4(),
        evidence_number="EV-LEGACY-99",
        case_id=uuid.UUID(case["id"]),
        original_filename="legacy_export.log",
        file_type="text/plain",
        file_size=128,
        storage_path=f"cases/{case['id']}/legacy_99.log",
        sha256_hash="a" * 64,
        collected_by=investigator_1["id"],
        collected_at=datetime.now(timezone.utc).replace(tzinfo=None),
        registered_by=admin_user["id"],
        current_custodian=investigator_1["id"],
    )
    db_session.add(legacy_ev)
    db_session.commit()

    # Empty notes case still generates valid PDF
    as_user(admin_user)
    pdf_no_notes = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert pdf_no_notes.status_code == status.HTTP_200_OK
    assert pdf_no_notes.content.startswith(b"%PDF")
    assert db_session.query(CustodyTransfer).filter(CustodyTransfer.evidence_id == legacy_ev.id).count() == 0

    # Add a case note and re-generate
    note_res = client.post(f"/api/cases/{case['id']}/notes", json={"content": "Verified chain of custody <OK> & ready."})
    assert note_res.status_code == status.HTTP_201_CREATED
    pdf_with_notes = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert pdf_with_notes.status_code == status.HTTP_200_OK
    assert pdf_with_notes.content.startswith(b"%PDF")
    assert len(pdf_with_notes.content) > 2000


def test_pht_timestamp_formatting_and_multiple_transfers(
    client, as_user, admin_user, investigator_1, investigator_2, db_session
):
    from src.reports.service import _format_pht
    from src.entities.models import CustodyTransfer, VerificationHistory

    # Naive UTC -> PHT (UTC+08:00)
    assert _format_pht(datetime(2026, 11, 24, 9, 54)) == "Nov 24, 2026, 5:54 PM"
    # Aware UTC -> PHT (UTC+08:00) crossing midnight
    assert _format_pht(datetime(2026, 11, 24, 16, 5, tzinfo=timezone.utc)) == "Nov 25, 2026, 12:05 AM"

    as_user(admin_user)
    case = client.post("/api/cases", json={"case_number": "PHT-XFER-001", "title": "Multi-Transfer Case"}).json()
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_2["id"])})

    as_user(investigator_1)
    ev = client.post(
        "/api/evidence",
        data={
            "case_id": case["id"],
            "evidence_number": "EV-MULTI-1",
            "collected_by": str(investigator_1["id"]),
            "collected_at": datetime(2026, 11, 24, 8, 0, tzinfo=timezone.utc).isoformat(),
        },
        files={"file": ("multi.bin", io.BytesIO(b"MULTI"), "application/octet-stream")},
    ).json()

    # Two genuine transfers for the same evidence item (inv1 -> inv2 -> admin)
    assert client.post(
        "/api/custody/transfer",
        json={"evidence_id": ev["id"], "to_custodian": str(investigator_2["id"]), "transfer_reason": "First transfer"},
    ).status_code == status.HTTP_201_CREATED
    as_user(investigator_2)
    assert client.post(
        "/api/custody/transfer",
        json={"evidence_id": ev["id"], "to_custodian": str(admin_user["id"]), "transfer_reason": "Second transfer"},
    ).status_code == status.HTTP_201_CREATED

    # Record a verification result
    db_session.add(
        VerificationHistory(
            evidence_id=ev["id"] if not isinstance(ev["id"], str) else __import__("uuid").UUID(ev["id"]),
            verification_method="stored_file",
            computed_hash=ev["sha256_hash"],
            is_match=True,
            verified_by=admin_user["id"],
        )
    )
    db_session.commit()

    as_user(admin_user)
    rep = client.get(f"/api/reports/cases/{case['id']}/pdf")
    assert rep.status_code == status.HTTP_200_OK
    assert rep.content.startswith(b"%PDF")
    # All 3 persisted custody rows remain intact (1 INITIAL_CUSTODY + 2 TRANSFER)
    ev_uuid = __import__("uuid").UUID(ev["id"])
    assert db_session.query(CustodyTransfer).filter(CustodyTransfer.evidence_id == ev_uuid).count() == 3


def test_dashboard_statistics(client, as_user, admin_user, investigator_1):
    as_user(admin_user)
    # Setup cases
    case1 = client.post("/api/cases", json={"case_number": "DASH-001", "title": "Dash Case 1"}).json()
    case2 = client.post("/api/cases", json={"case_number": "DASH-002", "title": "Dash Case 2"}).json()
    client.patch(f"/api/cases/{case2['id']}/status", json={"status": "in_progress"})

    # Assign investigator_1 to case1 only
    client.post(f"/api/cases/{case1['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})

    # Register evidence for case1 (collector=investigator_1) and case2 (collector=admin_user)
    for c, ev_num, ftype, coll_id in [
        (case1, "DASH-EV-1", "image/png", investigator_1["id"]),
        (case2, "DASH-EV-2", "text/plain", admin_user["id"]),
    ]:
        form_data = {
            "case_id": c["id"],
            "evidence_number": ev_num,
            "collected_by": str(coll_id),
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
    assert inv_dash["open_cases"] == 0
    assert inv_dash["in_progress_cases"] == 1
