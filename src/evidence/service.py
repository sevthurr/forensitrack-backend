import hashlib
import io
import logging
import re
from datetime import datetime, timezone
from uuid import UUID, uuid4
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import select, func, or_, desc, text
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from src.core.config import settings
from src.entities.models import (
    Evidence,
    EvidenceRecovery,
    CustodyTransfer,
    Case,
    CaseAssignment,
    Profile,
    VerificationHistory,
    utc_now,
)
from src.audit.service import record_audit
from src.cases.service import ensure_case_open, get_case, transition_case_to_in_progress_if_open
from src.evidence.storage import (
    StorageConflictError,
    StorageError,
    StorageFileNotFoundError,
    storage_service,
)

logger = logging.getLogger(__name__)
CHUNK_SIZE = 65536


def compute_sha256_chunked(file_bytes: bytes) -> str:
    """
    Computes SHA-256 digest on raw bytes in chunks.
    """
    hasher = hashlib.sha256()
    buffer = io.BytesIO(file_bytes)
    while chunk := buffer.read(CHUNK_SIZE):
        hasher.update(chunk)
    return hasher.hexdigest().lower()


def read_and_hash_upload_bounded(
    upload: UploadFile,
    max_bytes: int,
    *,
    retain_bytes: bool = True,
) -> tuple[bytes | None, int, str]:
    """
    Reads an UploadFile in 64 KB chunks while computing its SHA-256 digest and
    enforcing max_bytes before buffering unboundedly in memory.
    """
    hasher = hashlib.sha256()
    buffer = bytearray() if retain_bytes else None
    total_size = 0

    upload.file.seek(0)
    while chunk := upload.file.read(CHUNK_SIZE):
        total_size += len(chunk)
        if total_size > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB",
            )
        hasher.update(chunk)
        if buffer is not None:
            buffer.extend(chunk)

    return (bytes(buffer) if buffer is not None else None), total_size, hasher.hexdigest().lower()


def sanitize_filename(filename: str) -> str:
    cleaned = re.sub(r"[^\w\.-]", "_", filename)
    return cleaned[:100]


def _active_storage_path(ev: Evidence) -> str:
    return ev.active_storage_path or ev.storage_path


def _upload_and_verify_copy(
    storage_path: str,
    file_bytes: bytes,
    mime_type: str | None,
    expected_sha256: str,
    *,
    bucket_name: str | None = None,
) -> str:
    """
    Uploads bytes with x-upsert=false and immediately verifies the stored object's
    SHA-256 against expected_sha256 before returning.
    """
    storage_service.upload_file(
        storage_path=storage_path,
        file_bytes=file_bytes,
        mime_type=mime_type,
        bucket_name=bucket_name,
    )
    try:
        stored_bytes = storage_service.download_file(storage_path, bucket_name=bucket_name)
        actual_hash = compute_sha256_chunked(stored_bytes)
        if actual_hash != expected_sha256.lower():
            raise StorageError(
                f"Uploaded object at '{storage_path}' failed SHA-256 verification."
            )
    except Exception as exc:
        try:
            storage_service.delete_file(storage_path, bucket_name=bucket_name)
        except Exception as cleanup_exc:
            logger.error("Post-verification cleanup failed for '%s': %s", storage_path, cleanup_exc)
        if isinstance(exc, StorageError):
            raise
        raise StorageError(f"Failed to verify uploaded object '{storage_path}': {exc}") from exc
    return storage_path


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
    # 1. Authorize user has access to case and ensure case is not closed
    case = get_case(db, case_id, current_user)
    ensure_case_open(case)

    # 2. Validate collector (any active administrator or investigator; case assignment not required)
    collector = db.get(Profile, collected_by)
    if not collector or not collector.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Collector profile not found or inactive",
        )

    if collector.role not in ("administrator", "investigator"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Collector must have role administrator or investigator",
        )

    # Initial custodian at intake is always the registering user (acceptance of intake custody)
    initial_custodian_id = current_user["id"]
    custodian_profile = collector if initial_custodian_id == collected_by else db.get(Profile, initial_custodian_id)
    initial_custodian_name = custodian_profile.full_name if custodian_profile else current_user.get("full_name")

    # 3. Stream-read, validate size, and compute SHA-256 in bounded chunks
    file_bytes, file_size, sha256_hash = read_and_hash_upload_bounded(
        file,
        settings.max_upload_size_bytes,
        retain_bytes=True,
    )

    if file_size == 0 or file_bytes is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty (0 bytes)",
        )

    # 4. Build unique, non-reusable storage paths
    evidence_id = uuid4()
    safe_name = sanitize_filename(file.filename or "evidence.bin")
    storage_path = f"cases/{case_id}/{evidence_id}_{safe_name}"
    archive_path = f"cases/{case_id}/{evidence_id}_{safe_name}"

    # 5. Upload & verify primary copy in `evidence` and backup copy in `evidence-archive`
    try:
        _upload_and_verify_copy(
            storage_path=storage_path,
            file_bytes=file_bytes,
            mime_type=file.content_type,
            expected_sha256=sha256_hash,
            bucket_name=storage_service.bucket,
        )
    except StorageConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Evidence storage upload failed: {exc}",
        ) from exc

    try:
        _upload_and_verify_copy(
            storage_path=archive_path,
            file_bytes=file_bytes,
            mime_type=file.content_type,
            expected_sha256=sha256_hash,
            bucket_name=storage_service.archive_bucket,
        )
    except StorageConflictError as exc:
        try:
            storage_service.delete_file(storage_path, bucket_name=storage_service.bucket)
        except Exception as cleanup_exc:
            logger.error("Rollback cleanup failed for primary '%s': %s", storage_path, cleanup_exc)
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except StorageError as exc:
        try:
            storage_service.delete_file(storage_path, bucket_name=storage_service.bucket)
        except Exception as cleanup_exc:
            logger.error("Rollback cleanup failed for primary '%s': %s", storage_path, cleanup_exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Protected archive upload failed: {exc}",
        ) from exc

    # 6. Create evidence record and audit log atomically; clean up only these new objects on DB failure
    evidence_item = Evidence(
        id=evidence_id,
        evidence_number=evidence_number.strip(),
        case_id=case_id,
        original_filename=file.filename or "unknown",
        file_type=file.content_type,
        file_size=file_size,
        storage_path=storage_path,
        archive_storage_path=archive_path,
        active_storage_path=storage_path,
        sha256_hash=sha256_hash,
        source_description=source_description.strip() if source_description else None,
        collected_by=collected_by,
        collected_at=collected_at,
        registered_by=current_user["id"],
        current_custodian=initial_custodian_id,
    )
    db.add(evidence_item)

    def _cleanup_new_registration_objects():
        for path, bkt in (
            (storage_path, storage_service.bucket),
            (archive_path, storage_service.archive_bucket),
        ):
            try:
                storage_service.delete_file(path, bucket_name=bkt)
            except Exception as cleanup_exc:
                logger.error("Orphaned storage cleanup failed for '%s' in '%s': %s", path, bkt, cleanup_exc)

    try:
        db.flush()
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="EVIDENCE_REGISTERED",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            details={
                "evidence_number": evidence_number.strip(),
                "case_id": str(case_id),
                "original_filename": evidence_item.original_filename,
                "file_type": evidence_item.file_type,
                "file_size": file_size,
                "sha256_hash": sha256_hash,
                "archive_storage_path": archive_path,
                "source_description": evidence_item.source_description,
                "collected_by": str(collected_by),
                "collector_name": collector.full_name,
                "initial_custodian": str(initial_custodian_id),
                "initial_custodian_name": initial_custodian_name,
                "collected_at": collected_at.isoformat(),
            },
        )

        if not _has_pg_trigger(db, "evidence_initial_custody_trigger"):
            initial_reason = (
                f"Initial collection from {evidence_item.source_description}"
                if evidence_item.source_description
                else "Initial evidence collection and registration"
            )
            initial_custody = CustodyTransfer(
                evidence_id=evidence_id,
                event_type="INITIAL_CUSTODY",
                from_custodian=None,
                to_custodian=initial_custodian_id,
                transfer_reason=initial_reason,
                transferred_by=current_user["id"],
            )
            db.add(initial_custody)
            db.flush()
            record_audit(
                db=db,
                actor_id=current_user["id"],
                action="INITIAL_CUSTODY_RECORDED",
                entity_type="EVIDENCE",
                entity_id=evidence_id,
                details={
                    "custody_record_id": str(initial_custody.id),
                    "evidence_number": evidence_number.strip(),
                    "case_id": str(case_id),
                    "initial_custodian_id": str(initial_custodian_id),
                    "collector_id": str(collected_by),
                    "registered_by": str(current_user["id"]),
                    "collected_at": collected_at.isoformat(),
                    "intake_at": initial_custody.transferred_at.isoformat(),
                },
                _system_authorized=True,
            )

        transition_case_to_in_progress_if_open(
            db=db,
            case_id=case_id,
            actor_id=current_user["id"],
            trigger="evidence_registered",
        )

        db.commit()
        db.refresh(evidence_item)
        return evidence_item
    except IntegrityError as exc:
        db.rollback()
        _cleanup_new_registration_objects()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence number already exists or conflicting storage path",
        ) from exc
    except Exception as exc:
        db.rollback()
        _cleanup_new_registration_objects()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database registration failed after upload; uploaded objects were cleaned up.",
        ) from exc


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
            "active_storage_path": _active_storage_path(ev),
            "archive_storage_path": ev.archive_storage_path,
            "has_archive": bool(ev.archive_storage_path),
            "is_recovered": bool(ev.active_storage_path and ev.active_storage_path != ev.storage_path),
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
    initial_custody_row = db.execute(
        select(CustodyTransfer.to_custodian, Profile.full_name)
        .join(Profile, CustodyTransfer.to_custodian == Profile.id)
        .where(
            CustodyTransfer.evidence_id == ev.id,
            CustodyTransfer.event_type == "INITIAL_CUSTODY",
        )
        .limit(1)
    ).first()

    return {
        "id": ev.id,
        "evidence_number": ev.evidence_number,
        "case_id": ev.case_id,
        "original_filename": ev.original_filename,
        "file_type": ev.file_type,
        "file_size": ev.file_size,
        "storage_path": ev.storage_path,
        "active_storage_path": _active_storage_path(ev),
        "archive_storage_path": ev.archive_storage_path,
        "has_archive": bool(ev.archive_storage_path),
        "is_recovered": bool(ev.active_storage_path and ev.active_storage_path != ev.storage_path),
        "sha256_hash": ev.sha256_hash,
        "source_description": ev.source_description,
        "collected_by": ev.collected_by,
        "collected_by_name": collector.full_name if collector else None,
        "collected_at": ev.collected_at,
        "registered_by": ev.registered_by,
        "registered_by_name": registrant.full_name if registrant else None,
        "initial_custodian": initial_custody_row[0] if initial_custody_row else None,
        "initial_custodian_name": initial_custody_row[1] if initial_custody_row else None,
        "current_custodian": ev.current_custodian,
        "current_custodian_name": custodian.full_name if custodian else None,
        "created_at": ev.created_at,
    }


def _retrieve_stored_bytes_with_hash(
    db: Session,
    ev: Evidence,
    current_user: dict,
    *,
    operation: str,
) -> tuple[bytes, str, bool]:
    """
    Retrieves actual bytes from Supabase Storage and computes SHA-256 against
    the registered hash. Raises 404 (FILE_NOT_FOUND) or 502 (STORAGE_ERROR)
    if retrieval fails, recording an audit event first.
    """
    active_path = _active_storage_path(ev)
    try:
        file_bytes = storage_service.download_file(active_path)
    except StorageFileNotFoundError as exc:
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="EVIDENCE_VERIFICATION_FAILED" if operation == "verify_stored" else "EVIDENCE_ACCESS_FAILED",
            entity_type="EVIDENCE",
            entity_id=ev.id,
            details={
                "operation": operation,
                "result": "FILE_NOT_FOUND",
                "storage_path": active_path,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"FILE_NOT_FOUND: Evidence file is missing from storage.",
        ) from exc
    except StorageError as exc:
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="EVIDENCE_VERIFICATION_FAILED" if operation == "verify_stored" else "EVIDENCE_ACCESS_FAILED",
            entity_type="EVIDENCE",
            entity_id=ev.id,
            details={
                "operation": operation,
                "result": "STORAGE_ERROR",
                "error": str(exc),
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"STORAGE_ERROR: Unable to retrieve evidence file from storage.",
        ) from exc

    computed_hash = compute_sha256_chunked(file_bytes)
    is_match = (computed_hash == ev.sha256_hash.lower())
    return file_bytes, computed_hash, is_match


def _serve_verified_evidence(
    db: Session,
    evidence_id: UUID,
    current_user: dict,
    *,
    operation: str,
    audit_action: str,
) -> tuple[bytes, Evidence]:
    ev = get_evidence(db, evidence_id, current_user)
    file_bytes, computed_hash, is_match = _retrieve_stored_bytes_with_hash(
        db, ev, current_user, operation=operation
    )

    if not is_match:
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="EVIDENCE_INTEGRITY_MISMATCH",
            entity_type="EVIDENCE",
            entity_id=ev.id,
            details={
                "operation": operation,
                "original_filename": ev.original_filename,
                "registered_hash": ev.sha256_hash,
                "computed_hash": computed_hash,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="INTEGRITY_MISMATCH: Stored evidence file failed SHA-256 integrity verification and cannot be served.",
        )

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action=audit_action,
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={
            "original_filename": ev.original_filename,
            "sha256_verified": True,
        },
    )
    db.commit()
    return file_bytes, ev


def download_evidence(db: Session, evidence_id: UUID, current_user: dict) -> tuple[bytes, Evidence]:
    return _serve_verified_evidence(
        db,
        evidence_id,
        current_user,
        operation="download",
        audit_action="EVIDENCE_DOWNLOADED",
    )


def preview_evidence(db: Session, evidence_id: UUID, current_user: dict) -> tuple[bytes, Evidence]:
    return _serve_verified_evidence(
        db,
        evidence_id,
        current_user,
        operation="preview",
        audit_action="EVIDENCE_PREVIEWED",
    )


def examine_mismatched_evidence(
    db: Session,
    evidence_id: UUID,
    reason: str,
    current_admin: dict,
) -> tuple[bytes, Evidence, str]:
    """
    Administrator-only retrieval of genuinely mismatched evidence for forensic examination.
    Rejects matching files (directing to normal download), records and commits an audit log
    before releasing bytes, and never mutates original evidence, custody, or verification records.
    """
    reason_clean = reason.strip()
    if not reason_clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Examination reason is required.",
        )

    ev = get_evidence(db, evidence_id, current_admin)
    file_bytes, computed_hash, is_match = _retrieve_stored_bytes_with_hash(
        db, ev, current_admin, operation="examine_download"
    )

    if is_match:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="INTEGRITY_MATCH: Stored evidence matches its registered SHA-256 hash. Use normal evidence download instead.",
        )

    try:
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="EVIDENCE_FORENSIC_EXAMINATION_DOWNLOAD",
            entity_type="EVIDENCE",
            entity_id=ev.id,
            details={
                "case_id": str(ev.case_id),
                "evidence_number": ev.evidence_number,
                "original_filename": ev.original_filename,
                "registered_sha256": ev.sha256_hash,
                "calculated_sha256": computed_hash,
                "reason": reason_clean,
                "examined_at": datetime.now(timezone.utc).isoformat(),
                "outcome": "MISMATCH_EXAMINATION_DOWNLOADED",
            },
        )
        db.commit()
    except Exception as exc:
        ev_id = ev.id
        db.rollback()
        logger.error("Audit logging failed for forensic examination download of %s: %s", ev_id, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Audit logging failed; forensic examination download denied.",
        ) from exc

    return file_bytes, ev, computed_hash


def verify_stored_file(db: Session, evidence_id: UUID, current_user: dict) -> dict:
    ev = get_evidence(db, evidence_id, current_user)

    _, computed_hash, is_match = _retrieve_stored_bytes_with_hash(
        db, ev, current_user, operation="verify_stored"
    )

    verification = VerificationHistory(
        evidence_id=ev.id,
        verification_method="stored_file",
        computed_hash=computed_hash,
        is_match=is_match,
        verified_by=current_user["id"],
    )
    db.add(verification)
    db.flush()

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="EVIDENCE_VERIFIED_STORED",
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={
            "verification_id": str(verification.id),
            "match_result": "MATCH" if is_match else "MISMATCH",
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


def verify_case_evidence_for_archive(
    db: Session,
    case_id: UUID,
    current_admin: dict,
) -> dict:
    """
    Verifies all registered evidence files for a case against their registered
    SHA-256 hashes prior to archiving, without holding DB row locks during slow
    object-storage downloads and without duplicating identical verification rows.
    """
    evidence_items = (
        db.execute(
            select(Evidence)
            .where(Evidence.case_id == case_id)
            .order_by(Evidence.created_at.asc())
        )
        .scalars()
        .all()
    )

    verified_count = 0
    mismatched_count = 0
    unavailable_count = 0
    issues: list[dict[str, str]] = []
    did_write_history = False

    for ev in evidence_items:
        active_path = _active_storage_path(ev)
        latest_verif = db.execute(
            select(VerificationHistory)
            .where(
                VerificationHistory.evidence_id == ev.id,
                VerificationHistory.verification_method == "stored_file",
            )
            .order_by(desc(VerificationHistory.verified_at))
            .limit(1)
        ).scalar_one_or_none()

        try:
            file_bytes = storage_service.download_file(active_path)
            computed_hash = compute_sha256_chunked(file_bytes)
            del file_bytes  # Release buffer immediately for Render Free memory safety
        except (StorageFileNotFoundError, StorageError) as exc:
            unavailable_count += 1
            reason_code = "FILE_NOT_FOUND" if isinstance(exc, StorageFileNotFoundError) else "STORAGE_ERROR"
            issues.append(
                {
                    "evidence_id": str(ev.id),
                    "evidence_number": ev.evidence_number,
                    "filename": ev.original_filename,
                    "status": "unavailable",
                    "detail": f"{reason_code}: Evidence file could not be retrieved from storage.",
                }
            )
            continue

        is_match = computed_hash == ev.sha256_hash.lower()
        if is_match:
            verified_count += 1
        else:
            mismatched_count += 1
            issues.append(
                {
                    "evidence_id": str(ev.id),
                    "evidence_number": ev.evidence_number,
                    "filename": ev.original_filename,
                    "status": "mismatched",
                    "detail": "Stored file SHA-256 does not match registered hash.",
                }
            )

        # Avoid duplicate verification history & audit entries on archive retries
        already_recorded_same = (
            latest_verif is not None
            and latest_verif.is_match == is_match
            and (latest_verif.computed_hash or "").lower() == computed_hash
        )
        if not already_recorded_same:
            verification = VerificationHistory(
                evidence_id=ev.id,
                verification_method="stored_file",
                computed_hash=computed_hash,
                is_match=is_match,
                verified_by=current_admin["id"],
            )
            db.add(verification)
            db.flush()
            record_audit(
                db=db,
                actor_id=current_admin["id"],
                action="EVIDENCE_VERIFIED_STORED",
                entity_type="EVIDENCE",
                entity_id=ev.id,
                details={
                    "verification_id": str(verification.id),
                    "match_result": "MATCH" if is_match else "MISMATCH",
                    "is_match": is_match,
                    "computed_hash": computed_hash,
                    "registered_hash": ev.sha256_hash,
                    "context": "pre_archive_verification",
                },
            )
            did_write_history = True

    if did_write_history:
        db.commit()

    total_count = len(evidence_items)
    summary_text = f"{verified_count} Verified · {mismatched_count} Mismatched · {unavailable_count} Unavailable"
    if total_count == 0:
        summary_text = "0 Verified · 0 Mismatched · 0 Unavailable (No registered evidence)"

    return {
        "verified_count": verified_count,
        "mismatched_count": mismatched_count,
        "unavailable_count": unavailable_count,
        "total_count": total_count,
        "summary_text": summary_text,
        "verified_at": utc_now().isoformat(),
        "issues": issues,
    }


def verify_uploaded_file(
    db: Session,
    evidence_id: UUID,
    comparison_file: UploadFile,
    current_user: dict,
) -> dict:
    ev = get_evidence(db, evidence_id, current_user)

    _, _, computed_hash = read_and_hash_upload_bounded(
        comparison_file,
        settings.max_upload_size_bytes,
        retain_bytes=False,
    )
    is_match = (computed_hash == ev.sha256_hash.lower())

    verification = VerificationHistory(
        evidence_id=ev.id,
        verification_method="uploaded_file",
        computed_hash=computed_hash,
        is_match=is_match,
        verified_by=current_user["id"],
    )
    db.add(verification)
    db.flush()

    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="EVIDENCE_VERIFIED_UPLOAD",
        entity_type="EVIDENCE",
        entity_id=ev.id,
        details={
            "verification_id": str(verification.id),
            "match_result": "MATCH" if is_match else "MISMATCH",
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


def _has_pg_proc(db: Session, proc_name: str) -> bool:
    if db.bind and db.bind.dialect.name == "postgresql":
        try:
            return bool(
                db.execute(
                    text("SELECT 1 FROM pg_proc WHERE proname = :name"),
                    {"name": proc_name},
                ).scalar()
            )
        except Exception:
            return False
    return False


def _has_pg_trigger(db: Session, trigger_name: str) -> bool:
    if db.bind and db.bind.dialect.name == "postgresql":
        try:
            return bool(
                db.execute(
                    text("SELECT 1 FROM pg_trigger WHERE tgname = :name AND NOT tgisinternal"),
                    {"name": trigger_name},
                ).scalar()
            )
        except Exception:
            return False
    return False


def initialize_evidence_archive(
    db: Session,
    evidence_id: UUID,
    local_file: UploadFile | None,
    current_admin: dict,
) -> dict:
    """
    Controlled archive initialization for pre-existing evidence records.
    Verifies SHA-256 against the immutable registered hash before uploading to
    `evidence-archive`; rejects tampered or missing files unless a matching
    local original is supplied.
    """
    ev = db.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")

    get_case(db, ev.case_id, current_admin)

    if ev.archive_storage_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Protected archive is already initialized for this evidence item.",
        )

    if local_file is not None:
        candidate_bytes, file_size, computed_hash = read_and_hash_upload_bounded(
            local_file,
            settings.max_upload_size_bytes,
            retain_bytes=True,
        )
        if file_size == 0 or candidate_bytes is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded original file is empty (0 bytes).",
            )
        source_label = "local_original"
    else:
        active_path = _active_storage_path(ev)
        try:
            candidate_bytes = storage_service.download_file(active_path, bucket_name=storage_service.bucket)
        except StorageFileNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="FILE_NOT_FOUND: Primary evidence file is missing; upload a verified local original to initialize the archive.",
            ) from exc
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"STORAGE_ERROR: Unable to retrieve primary evidence file: {exc}",
            ) from exc
        computed_hash = compute_sha256_chunked(candidate_bytes)
        source_label = "stored_primary"

    if computed_hash != ev.sha256_hash.lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "INTEGRITY_MISMATCH: Cannot initialize archive because the candidate file "
                "does not match the immutable registered SHA-256 hash."
            ),
        )

    safe_name = sanitize_filename(ev.original_filename or "evidence.bin")
    archive_path = f"cases/{ev.case_id}/{ev.id}_{safe_name}"

    try:
        _upload_and_verify_copy(
            storage_path=archive_path,
            file_bytes=candidate_bytes,
            mime_type=ev.file_type,
            expected_sha256=ev.sha256_hash,
            bucket_name=storage_service.archive_bucket,
        )
    except StorageConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Protected archive upload failed: {exc}",
        ) from exc

    try:
        if _has_pg_proc(db, "initialize_evidence_archive"):
            db.execute(
                text("SELECT public.initialize_evidence_archive(:evidence_id, :archive_path, :actor_id)"),
                {
                    "evidence_id": ev.id,
                    "archive_path": archive_path,
                    "actor_id": current_admin["id"],
                },
            )
            db.commit()
        else:
            ev.archive_storage_path = archive_path
            record_audit(
                db=db,
                actor_id=current_admin["id"],
                action="EVIDENCE_ARCHIVE_INITIALIZED",
                entity_type="EVIDENCE",
                entity_id=ev.id,
                details={
                    "evidence_number": ev.evidence_number,
                    "archive_storage_path": archive_path,
                    "registered_sha256": ev.sha256_hash,
                    "source": source_label,
                },
                _system_authorized=True,
            )
            db.commit()
    except Exception as exc:
        db.rollback()
        try:
            storage_service.delete_file(archive_path, bucket_name=storage_service.archive_bucket)
        except Exception as cleanup_exc:
            logger.error("Archive cleanup failed for '%s': %s", archive_path, cleanup_exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist archive metadata; archive upload was cleaned up.",
        ) from exc

    return get_evidence_detail(db, ev.id, current_admin)


def recover_evidence(
    db: Session,
    evidence_id: UUID,
    method: str,
    reason: str,
    local_file: UploadFile | None,
    current_admin: dict,
) -> dict:
    """
    Administrator-only verified recovery from `protected_backup` or `local_original`.
    Preserves any existing altered primary object before writing the verified recovery
    candidate to a new unique path, updates active_storage_path without mutating
    original evidence metadata, and commits an EvidenceRecovery + EVIDENCE_RECOVERED audit.
    """
    method_clean = method.strip().lower()
    if method_clean not in ("protected_backup", "local_original"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid recovery method. Must be 'protected_backup' or 'local_original'.",
        )

    reason_clean = reason.strip()
    if not reason_clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Recovery reason is required.",
        )
    if len(reason_clean) > 500:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Recovery reason must be 500 characters or fewer.",
        )

    ev = db.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")

    get_case(db, ev.case_id, current_admin)

    def _audit_failed_attempt(failure_code: str, candidate_hash: str | None = None, detail_msg: str = ""):
        try:
            record_audit(
                db=db,
                actor_id=current_admin["id"],
                action="EVIDENCE_RECOVERY_FAILED",
                entity_type="EVIDENCE",
                entity_id=ev.id,
                details={
                    "recovery_method": method_clean,
                    "reason": reason_clean,
                    "failure_code": failure_code,
                    "registered_sha256": ev.sha256_hash,
                    "candidate_sha256": candidate_hash,
                    "detail": detail_msg,
                },
            )
            db.commit()
        except Exception as audit_exc:
            db.rollback()
            logger.warning("Could not record failed recovery audit for %s: %s", ev.id, audit_exc)

    # 1. Obtain and verify recovery candidate against immutable registered SHA-256
    if method_clean == "protected_backup":
        if not ev.archive_storage_path:
            _audit_failed_attempt("BACKUP_MISSING", detail_msg="No protected archive path registered.")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="BACKUP_MISSING: No protected backup exists for this evidence item.",
            )
        try:
            candidate_bytes = storage_service.download_file(
                ev.archive_storage_path,
                bucket_name=storage_service.archive_bucket,
            )
        except StorageFileNotFoundError as exc:
            _audit_failed_attempt("BACKUP_MISSING", detail_msg=str(exc))
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="BACKUP_MISSING: Protected backup object is missing from archive storage.",
            ) from exc
        except StorageError as exc:
            _audit_failed_attempt("STORAGE_ERROR", detail_msg=str(exc))
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"STORAGE_ERROR: Unable to retrieve protected backup: {exc}",
            ) from exc

        candidate_hash = compute_sha256_chunked(candidate_bytes)
        if candidate_hash != ev.sha256_hash.lower():
            _audit_failed_attempt("BACKUP_INTEGRITY_MISMATCH", candidate_hash=candidate_hash)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="BACKUP_INTEGRITY_MISMATCH: Protected backup does not match the registered SHA-256 hash.",
            )
    else:
        if local_file is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="A local original file is required for local_original recovery.",
            )
        candidate_bytes, file_size, candidate_hash = read_and_hash_upload_bounded(
            local_file,
            settings.max_upload_size_bytes,
            retain_bytes=True,
        )
        if file_size == 0 or candidate_bytes is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded local original file is empty (0 bytes).",
            )
        if candidate_hash != ev.sha256_hash.lower():
            _audit_failed_attempt("LOCAL_HASH_MISMATCH", candidate_hash=candidate_hash)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="LOCAL_HASH_MISMATCH: Uploaded local file does not match the immutable registered SHA-256 hash.",
            )

    # 2. Preserve existing altered primary object BEFORE replacing active reference
    recovery_id = uuid4()
    safe_name = sanitize_filename(ev.original_filename or "evidence.bin")
    prev_path = _active_storage_path(ev)
    preserved_altered_path: str | None = None
    altered_sha256: str | None = None
    previous_object_status: str

    try:
        current_bytes = storage_service.download_file(prev_path, bucket_name=storage_service.bucket)
        current_hash = compute_sha256_chunked(current_bytes)
        if current_hash != ev.sha256_hash.lower():
            altered_sha256 = current_hash
            preserved_altered_path = f"cases/{ev.case_id}/altered/{ev.id}_{recovery_id}_{safe_name}"
            _upload_and_verify_copy(
                storage_path=preserved_altered_path,
                file_bytes=current_bytes,
                mime_type=ev.file_type,
                expected_sha256=altered_sha256,
                bucket_name=storage_service.bucket,
            )
            previous_object_status = "mismatched_preserved"
        else:
            previous_object_status = "matched"
    except StorageFileNotFoundError:
        previous_object_status = "missing"
    except StorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"PRESERVATION_FAILED: Unable to preserve altered evidence before recovery: {exc}",
        ) from exc

    # 3. Upload verified recovery candidate to a new unique, non-overwriting path
    new_storage_path = f"cases/{ev.case_id}/recovered/{ev.id}_{recovery_id}_{safe_name}"
    try:
        _upload_and_verify_copy(
            storage_path=new_storage_path,
            file_bytes=candidate_bytes,
            mime_type=ev.file_type,
            expected_sha256=ev.sha256_hash,
            bucket_name=storage_service.bucket,
        )
    except StorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"STORAGE_ERROR: Failed to store recovered evidence object: {exc}",
        ) from exc

    # Initialize missing archive from verified local original if needed
    new_archive_path: str | None = None
    if method_clean == "local_original" and not ev.archive_storage_path:
        candidate_archive_path = f"cases/{ev.case_id}/{ev.id}_{safe_name}"
        try:
            _upload_and_verify_copy(
                storage_path=candidate_archive_path,
                file_bytes=candidate_bytes,
                mime_type=ev.file_type,
                expected_sha256=ev.sha256_hash,
                bucket_name=storage_service.archive_bucket,
            )
            new_archive_path = candidate_archive_path
        except StorageError as exc:
            try:
                storage_service.delete_file(new_storage_path, bucket_name=storage_service.bucket)
            except Exception as cleanup_exc:
                logger.error("Rollback cleanup failed for '%s': %s", new_storage_path, cleanup_exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"STORAGE_ERROR: Failed to initialize protected archive during recovery: {exc}",
            ) from exc

    # 4. Persist recovery record, active_storage_path, and audit log atomically
    try:
        if _has_pg_proc(db, "recover_evidence_object"):
            db.execute(
                text("""
                    SELECT public.recover_evidence_object(
                        :recovery_id, :evidence_id, :method, :reason,
                        :recovered_sha256, :prev_path, :new_path,
                        :preserved_path, :altered_sha256, :prev_status,
                        :actor_id, :new_archive_path
                    )
                """),
                {
                    "recovery_id": recovery_id,
                    "evidence_id": ev.id,
                    "method": method_clean,
                    "reason": reason_clean,
                    "recovered_sha256": candidate_hash,
                    "prev_path": prev_path,
                    "new_path": new_storage_path,
                    "preserved_path": preserved_altered_path,
                    "altered_sha256": altered_sha256,
                    "prev_status": previous_object_status,
                    "actor_id": current_admin["id"],
                    "new_archive_path": new_archive_path,
                },
            )
            db.commit()
            recovery_row = db.get(EvidenceRecovery, recovery_id)
        else:
            recovery_row = EvidenceRecovery(
                id=recovery_id,
                evidence_id=ev.id,
                recovery_method=method_clean,
                recovery_reason=reason_clean,
                registered_sha256=ev.sha256_hash,
                recovered_sha256=candidate_hash,
                previous_storage_path=prev_path,
                new_storage_path=new_storage_path,
                preserved_altered_path=preserved_altered_path,
                altered_sha256=altered_sha256,
                previous_object_status=previous_object_status,
                recovered_by=current_admin["id"],
            )
            db.add(recovery_row)
            ev.active_storage_path = new_storage_path
            if new_archive_path and not ev.archive_storage_path:
                ev.archive_storage_path = new_archive_path

            record_audit(
                db=db,
                actor_id=current_admin["id"],
                action="EVIDENCE_RECOVERED",
                entity_type="EVIDENCE",
                entity_id=ev.id,
                details={
                    "recovery_id": str(recovery_id),
                    "case_id": str(ev.case_id),
                    "recovery_method": method_clean,
                    "reason": reason_clean,
                    "registered_sha256": ev.sha256_hash,
                    "recovered_sha256": candidate_hash,
                    "previous_storage_path": prev_path,
                    "new_storage_path": new_storage_path,
                    "preserved_altered_path": preserved_altered_path,
                    "altered_sha256": altered_sha256,
                    "previous_object_status": previous_object_status,
                    "outcome": "RECOVERED",
                },
                _system_authorized=True,
            )
            db.commit()
            db.refresh(recovery_row)
            db.refresh(ev)
    except Exception as exc:
        ev_id = ev.id
        db.rollback()
        try:
            storage_service.delete_file(new_storage_path, bucket_name=storage_service.bucket)
        except Exception as cleanup_exc:
            logger.error("Recovery rollback cleanup failed for '%s': %s", new_storage_path, cleanup_exc)
        if new_archive_path:
            try:
                storage_service.delete_file(new_archive_path, bucket_name=storage_service.archive_bucket)
            except Exception as cleanup_exc:
                logger.error("Archive rollback cleanup failed for '%s': %s", new_archive_path, cleanup_exc)
        logger.error("Recovery persistence failed for %s: %s", ev_id, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Recovery persistence or audit logging failed; recovery aborted.",
        ) from exc

    actor = db.get(Profile, current_admin["id"])
    return {
        "id": recovery_row.id,
        "evidence_id": recovery_row.evidence_id,
        "recovery_method": recovery_row.recovery_method,
        "recovery_reason": recovery_row.recovery_reason,
        "registered_sha256": recovery_row.registered_sha256,
        "recovered_sha256": recovery_row.recovered_sha256,
        "previous_storage_path": recovery_row.previous_storage_path,
        "new_storage_path": recovery_row.new_storage_path,
        "preserved_altered_path": recovery_row.preserved_altered_path,
        "altered_sha256": recovery_row.altered_sha256,
        "previous_object_status": recovery_row.previous_object_status,
        "recovered_by": recovery_row.recovered_by,
        "recovered_by_name": actor.full_name if actor else None,
        "recovered_at": recovery_row.recovered_at,
        "has_archive": bool(ev.archive_storage_path),
        "is_recovered": bool(ev.active_storage_path and ev.active_storage_path != ev.storage_path),
    }


def list_recovery_history(db: Session, evidence_id: UUID, current_user: dict) -> list[dict]:
    ev = get_evidence(db, evidence_id, current_user)
    rows = db.execute(
        select(
            EvidenceRecovery.id,
            EvidenceRecovery.evidence_id,
            EvidenceRecovery.recovery_method,
            EvidenceRecovery.recovery_reason,
            EvidenceRecovery.registered_sha256,
            EvidenceRecovery.recovered_sha256,
            EvidenceRecovery.previous_storage_path,
            EvidenceRecovery.new_storage_path,
            EvidenceRecovery.preserved_altered_path,
            EvidenceRecovery.altered_sha256,
            EvidenceRecovery.previous_object_status,
            EvidenceRecovery.recovered_by,
            Profile.full_name.label("recovered_by_name"),
            EvidenceRecovery.recovered_at,
        )
        .join(Profile, EvidenceRecovery.recovered_by == Profile.id)
        .where(EvidenceRecovery.evidence_id == ev.id)
        .order_by(desc(EvidenceRecovery.recovered_at))
    ).mappings().all()

    results = []
    for r in rows:
        item = dict(r)
        item["has_archive"] = bool(ev.archive_storage_path)
        item["is_recovered"] = bool(ev.active_storage_path and ev.active_storage_path != ev.storage_path)
        results.append(item)
    return results
