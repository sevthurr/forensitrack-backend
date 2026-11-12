import hashlib
import io
import re
from datetime import datetime, timezone
from uuid import UUID, uuid4
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import select, func, or_, desc
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from src.core.config import settings
from src.entities.models import (
    Evidence,
    Case,
    CaseAssignment,
    Profile,
    VerificationHistory,
)
from src.audit.service import record_audit
from src.cases.service import get_case
from src.evidence.storage import storage_service


def compute_sha256_chunked(file_bytes: bytes) -> str:
    """
    Computes SHA-256 digest on raw bytes in chunks.
    """
    hasher = hashlib.sha256()
    buffer = io.BytesIO(file_bytes)
    while chunk := buffer.read(65536):
        hasher.update(chunk)
    return hasher.hexdigest().lower()


def sanitize_filename(filename: str) -> str:
    cleaned = re.sub(r"[^\w\.-]", "_", filename)
    return cleaned[:100]


def register_evidence(
    db: Session,
    case_id: UUID,
    evidence_number: str,
    source_description: str | None,
    collected_by: UUID,
    collected_at: datetime,
    file: UploadFile,
    current_user: dict,
) -> Evidence:
    # 1. Authorize user has access to case
    get_case(db, case_id, current_user)

    # 2. Validate collector
    collector = db.get(Profile, collected_by)
    if not collector or not collector.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Collector profile not found or inactive",
        )

    # 3. Read and validate file bytes
    file_bytes = file.file.read()
    file_size = len(file_bytes)

    if file_size == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty (0 bytes)",
        )

    if file_size > settings.max_upload_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.max_upload_size_bytes // (1024 * 1024)} MB",
        )

    # 4. Compute SHA-256
    sha256_hash = compute_sha256_chunked(file_bytes)

    # 5. Build storage path
    evidence_id = uuid4()
    safe_name = sanitize_filename(file.filename or "evidence.bin")
    storage_path = f"cases/{case_id}/{evidence_id}_{safe_name}"

    # 6. Upload to private storage
    storage_service.upload_file(
        storage_path=storage_path,
        file_bytes=file_bytes,
        mime_type=file.content_type,
    )

    # 7. Create evidence record
    evidence_item = Evidence(
        id=evidence_id,
        evidence_number=evidence_number.strip(),
        case_id=case_id,
        original_filename=file.filename or "unknown",
        file_type=file.content_type,
        file_size=file_size,
        storage_path=storage_path,
        sha256_hash=sha256_hash,
        source_description=source_description.strip() if source_description else None,
        collected_by=collected_by,
        collected_at=collected_at,
        registered_by=current_user["id"],
        current_custodian=collected_by,
    )
    db.add(evidence_item)

    try:
        db.flush()
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="EVIDENCE_REGISTERED",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            details={
                "evidence_number": evidence_number,
                "case_id": str(case_id),
                "original_filename": evidence_item.original_filename,
                "file_type": evidence_item.file_type,
                "file_size": file_size,
                "sha256_hash": sha256_hash,
                "source_description": evidence_item.source_description,
                "collected_by": str(collected_by),
                "collector_name": collector.full_name,
                "collected_at": collected_at.isoformat(),
            },
        )
        db.commit()
        db.refresh(evidence_item)
        return evidence_item
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence number already exists or conflicting storage path",
        )


def list_evidence(
    db: Session,
    current_user: dict,
    case_id: UUID | None = None,
    file_type: str | None = None,
    search: str | None = None,
    skip: int = 0,
    limit: int = 50,
) -> tuple[int, list[dict]]:
    query = (
        select(
            Evidence,
            Profile.full_name.label("collector_name"),
        )
        .join(Profile, Evidence.collected_by == Profile.id)
    )

    # Scoping check
    if current_user.get("role") != "administrator":
        query = query.join(
            CaseAssignment,
            Evidence.case_id == CaseAssignment.case_id,
        ).where(CaseAssignment.investigator_id == current_user["id"])

    if case_id:
        query = query.where(Evidence.case_id == case_id)

    if file_type:
        query = query.where(Evidence.file_type.ilike(f"%{file_type.strip()}%"))

    if search:
        pattern = f"%{search.strip()}%"
        query = query.where(
            or_(
                Evidence.evidence_number.ilike(pattern),
                Evidence.original_filename.ilike(pattern),
                Evidence.source_description.ilike(pattern),
            )
        )

    total_query = select(func.count()).select_from(query.subquery())
    total = db.scalar(total_query) or 0

    rows = db.execute(
        query.order_by(desc(Evidence.created_at)).offset(skip).limit(limit)
    ).all()

    items = []
    for ev, collector_name in rows:
        items.append({
            "id": ev.id,
            "evidence_number": ev.evidence_number,
            "case_id": ev.case_id,
            "original_filename": ev.original_filename,
            "file_type": ev.file_type,
            "file_size": ev.file_size,
            "storage_path": ev.storage_path,
            "sha256_hash": ev.sha256_hash,
            "source_description": ev.source_description,
            "collected_by": ev.collected_by,
            "collected_by_name": collector_name,
            "collected_at": ev.collected_at,
            "registered_by": ev.registered_by,
            "current_custodian": ev.current_custodian,
            "created_at": ev.created_at,
        })

    return total, items


def get_evidence(db: Session, evidence_id: UUID, current_user: dict) -> Evidence:
    evidence_item = db.get(Evidence, evidence_id)
    if not evidence_item:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found",
        )

    # Check case access
    get_case(db, evidence_item.case_id, current_user)
    return evidence_item


def get_evidence_detail(db: Session, evidence_id: UUID, current_user: dict) -> dict:
    ev = get_evidence(db, evidence_id, current_user)

    collector = db.get(Profile, ev.collected_by)
    registrant = db.get(Profile, ev.registered_by)
    custodian = db.get(Profile, ev.current_custodian)

    return {
        "id": ev.id,
        "evidence_number": ev.evidence_number,
        "case_id": ev.case_id,
        "original_filename": ev.original_filename,
        "file_type": ev.file_type,
        "file_size": ev.file_size,
        "storage_path": ev.storage_path,
        "sha256_hash": ev.sha256_hash,
        "source_description": ev.source_description,
        "collected_by": ev.collected_by,
        "collected_by_name": collector.full_name if collector else None,
        "collected_at": ev.collected_at,
        "registered_by": ev.registered_by,
        "registered_by_name": registrant.full_name if registrant else None,
        "current_custodian": ev.current_custodian,
        "current_custodian_name": custodian.full_name if custodian else None,
        "created_at": ev.created_at,
    }


def download_evidence(db: Session, evidence_id: UUID, current_user: dict) -> tuple[bytes, Evidence]:
    ev = get_evidence(db, evidence_id, current_user)
    file_bytes = storage_service.download_file(ev.storage_path)

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="EVIDENCE_DOWNLOADED",
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={"original_filename": ev.original_filename},
    )
    db.commit()
    return file_bytes, ev


def preview_evidence(db: Session, evidence_id: UUID, current_user: dict) -> tuple[bytes, Evidence]:
    ev = get_evidence(db, evidence_id, current_user)
    file_bytes = storage_service.download_file(ev.storage_path)

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="EVIDENCE_PREVIEWED",
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={"original_filename": ev.original_filename},
    )
    db.commit()
    return file_bytes, ev


def verify_stored_file(db: Session, evidence_id: UUID, current_user: dict) -> dict:
    ev = get_evidence(db, evidence_id, current_user)

    file_bytes = storage_service.download_file(ev.storage_path)
    computed_hash = compute_sha256_chunked(file_bytes)
    is_match = (computed_hash == ev.sha256_hash.lower())

    verification = VerificationHistory(
        evidence_id=ev.id,
        verification_method="stored_file",
        computed_hash=computed_hash,
        is_match=is_match,
        verified_by=current_user["id"],
    )
    db.add(verification)

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="EVIDENCE_VERIFIED_STORED",
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={
            "verification_id": str(verification.id),
            "is_match": is_match,
            "computed_hash": computed_hash,
            "registered_hash": ev.sha256_hash,
        },
    )
    db.commit()
    db.refresh(verification)

    verifier = db.get(Profile, current_user["id"])

    return {
        "id": verification.id,
        "evidence_id": ev.id,
        "verification_method": "stored_file",
        "registered_hash": ev.sha256_hash,
        "computed_hash": computed_hash,
        "is_match": is_match,
        "match_result": "MATCH" if is_match else "MISMATCH",
        "verified_by": current_user["id"],
        "verified_by_name": verifier.full_name if verifier else None,
        "verified_at": verification.verified_at,
    }


def verify_uploaded_file(
    db: Session,
    evidence_id: UUID,
    comparison_file: UploadFile,
    current_user: dict,
) -> dict:
    ev = get_evidence(db, evidence_id, current_user)

    file_bytes = comparison_file.file.read()
    computed_hash = compute_sha256_chunked(file_bytes)
    is_match = (computed_hash == ev.sha256_hash.lower())

    verification = VerificationHistory(
        evidence_id=ev.id,
        verification_method="uploaded_file",
        computed_hash=computed_hash,
        is_match=is_match,
        verified_by=current_user["id"],
    )
    db.add(verification)

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="EVIDENCE_VERIFIED_UPLOAD",
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={
            "verification_id": str(verification.id),
            "is_match": is_match,
            "comparison_filename": comparison_file.filename,
            "computed_hash": computed_hash,
            "registered_hash": ev.sha256_hash,
        },
    )
    db.commit()
    db.refresh(verification)

    verifier = db.get(Profile, current_user["id"])

    return {
        "id": verification.id,
        "evidence_id": ev.id,
        "verification_method": "uploaded_file",
        "registered_hash": ev.sha256_hash,
        "computed_hash": computed_hash,
        "is_match": is_match,
        "match_result": "MATCH" if is_match else "MISMATCH",
        "verified_by": current_user["id"],
        "verified_by_name": verifier.full_name if verifier else None,
        "verified_at": verification.verified_at,
    }


def list_verification_history(db: Session, evidence_id: UUID, current_user: dict) -> list[dict]:
    ev = get_evidence(db, evidence_id, current_user)

    rows = db.execute(
        select(
            VerificationHistory.id,
            VerificationHistory.evidence_id,
            VerificationHistory.verification_method,
            VerificationHistory.computed_hash,
            VerificationHistory.is_match,
            VerificationHistory.verified_by,
            Profile.full_name.label("verified_by_name"),
            VerificationHistory.verified_at,
        )
        .join(Profile, VerificationHistory.verified_by == Profile.id)
        .where(VerificationHistory.evidence_id == evidence_id)
        .order_by(desc(VerificationHistory.verified_at))
    ).mappings().all()

    results = []
    for r in rows:
        item = dict(r)
        item["registered_hash"] = ev.sha256_hash
        item["match_result"] = "MATCH" if item["is_match"] else "MISMATCH"
        results.append(item)

    return results
