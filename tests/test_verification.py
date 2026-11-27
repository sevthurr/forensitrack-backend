import io
import hashlib
from datetime import datetime, timezone
from fastapi import status


def test_verify_stored_file_match_and_mismatch(admin_client, investigator_1, mock_storage):
    case = admin_client.post("/api/cases", json={"case_number": "VER-CASE-001", "title": "Verification Case"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    original_data = b"ORIGINAL INTEGRITY VERIFICATION DATA"

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-VER-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("log.txt", io.BytesIO(original_data), "text/plain")}
    ev = admin_client.post("/api/evidence", data=form_data, files=files).json()

    # 1. Method A: Stored file matches
    match_res = admin_client.post(f"/api/evidence/{ev['id']}/verify-stored")
    assert match_res.status_code == status.HTTP_200_OK
    match_data = match_res.json()
    assert match_data["is_match"] is True
    assert match_data["match_result"] == "MATCH"
    assert match_data["verification_method"] == "stored_file"

    # 2. Tamper stored file directly in storage
    tampered_bytes = b"TAMPERED DATA INSERTED INTO STORAGE"
    tampered_hash = hashlib.sha256(tampered_bytes).hexdigest()
    mock_storage.objects[ev["storage_path"]] = tampered_bytes

    mismatch_res = admin_client.post(f"/api/evidence/{ev['id']}/verify-stored")
    assert mismatch_res.status_code == status.HTTP_200_OK
    mismatch_data = mismatch_res.json()
    assert mismatch_data["is_match"] is False
    assert mismatch_data["match_result"] == "MISMATCH"
    assert mismatch_data["registered_hash"] == ev["sha256_hash"]
    assert mismatch_data["computed_hash"] == tampered_hash

    # Repeat verification does NOT replace the original registered hash
    repeat_res = admin_client.post(f"/api/evidence/{ev['id']}/verify-stored")
    assert repeat_res.status_code == status.HTTP_200_OK
    assert repeat_res.json()["registered_hash"] == ev["sha256_hash"]
    assert repeat_res.json()["match_result"] == "MISMATCH"

    ev_after = admin_client.get(f"/api/evidence/{ev['id']}").json()
    assert ev_after["sha256_hash"] == ev["sha256_hash"]

    # Tampered file is not served for download or preview
    assert admin_client.get(f"/api/evidence/{ev['id']}/download").status_code == status.HTTP_409_CONFLICT
    assert admin_client.get(f"/api/evidence/{ev['id']}/preview").status_code == status.HTTP_409_CONFLICT

    # 3. Check verification history contains all three records
    hist_res = admin_client.get(f"/api/evidence/{ev['id']}/verification-history")
    assert hist_res.status_code == status.HTTP_200_OK
    history = hist_res.json()
    assert len(history) == 3

    # 4. Audit log records stored-file verification mismatches
    audit_res = admin_client.get(f"/api/audit?entity_id={ev['id']}&action=EVIDENCE_VERIFIED_STORED")
    assert audit_res.status_code == status.HTTP_200_OK
    assert audit_res.json()["total"] == 3


def test_verify_uploaded_file_match_and_mismatch(admin_client, investigator_1):
    case = admin_client.post("/api/cases", json={"case_number": "VER-UPLOAD-001", "title": "Upload Verify Case"}).json()
    admin_client.post(f"/api/cases/{case['id']}/assignments", json={"investigator_id": str(investigator_1["id"])})
    original_data = b"HASH COMPLIANT EVIDENCE PACKET"

    form_data = {
        "case_id": case["id"],
        "evidence_number": "EV-UPLOAD-001",
        "collected_by": str(investigator_1["id"]),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
    files = {"file": ("packet.pcap", io.BytesIO(original_data), "application/octet-stream")}
    ev = admin_client.post("/api/evidence", data=form_data, files=files).json()

    # 1. Method B: Identical comparison file uploaded -> MATCH
    cmp_match_file = {"comparison_file": ("packet_copy.pcap", io.BytesIO(original_data), "application/octet-stream")}
    res_match = admin_client.post(f"/api/evidence/{ev['id']}/verify-upload", files=cmp_match_file)
    assert res_match.status_code == status.HTTP_200_OK
    assert res_match.json()["match_result"] == "MATCH"

    # 2. Method B: Altered comparison file uploaded -> MISMATCH
    cmp_mismatch_file = {"comparison_file": ("packet_altered.pcap", io.BytesIO(b"ALTERED PACKET DATA"), "application/octet-stream")}
    res_mismatch = admin_client.post(f"/api/evidence/{ev['id']}/verify-upload", files=cmp_mismatch_file)
    assert res_mismatch.status_code == status.HTTP_200_OK
    assert res_mismatch.json()["match_result"] == "MISMATCH"
