from datetime import datetime
from pathlib import PurePosixPath
from urllib.parse import quote
from uuid import UUID
from typing import Annotated
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user, require_administrator
from src.database.core import get_db
from src.evidence.schemas import (
    EvidenceResponse,
    EvidenceListResponse,
    EvidenceHashResponse,
    EvidenceRecoveryResponse,
    ForensicExaminationRequest,
    VerificationResultResponse,
)
from src.evidence.storage import storage_service
from src.evidence.service import (
    register_evidence as service_register_evidence,
    list_evidence as service_list_evidence,
    get_evidence_detail,
    download_evidence,
    preview_evidence,
    examine_mismatched_evidence,
    initialize_evidence_archive,
    recover_evidence,
    list_recovery_history,
    sanitize_filename,
    verify_stored_file,
    verify_uploaded_file,
    list_verification_history,
)

router = APIRouter(prefix="/api/evidence", tags=["Evidence"])


def _content_disposition(disposition: str, filename: str) -> str:
    ascii_name = filename.encode("ascii", "replace").decode("ascii").replace('"', "_").replace("\r", "").replace("\n", "")
    utf8_name = quote(filename, safe="")
    return f'{disposition}; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}'


def _examination_filename(original_filename: str) -> str:
    base = sanitize_filename(PurePosixPath(original_filename.replace("\\", "/")).name or "evidence.bin")
    p = PurePosixPath(base)
    if p.suffix and p.stem:
        return f"{p.stem}_FORENSIC_EXAMINATION{p.suffix}"
    return f"{base}_FORENSIC_EXAMINATION"


@router.post("", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
def register_digital_evidence(
    case_id: Annotated[UUID, Form(description="Associated Case ID")],
    evidence_number: Annotated[str, Form(description="Unique Evidence Number (e.g. EV-2026-001)")],
    collected_by: Annotated[UUID, Form(description="Profile ID of the user who collected the evidence")],
    collected_at: Annotated[datetime, Form(description="ISO timestamp of collection")],
    file: Annotated[UploadFile, File(description="Digital evidence file")],
    source_description: Annotated[str | None, Form(description="Source description or location")] = None,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Register new digital evidence with backend SHA-256 computation and private storage upload.
    Authorized for Administrators and assigned Case Investigators.
    """
    ev = service_register_evidence(
        db=db,
        case_id=case_id,
        evidence_number=evidence_number,
        source_description=source_description,
        collected_by=collected_by,
        collected_at=collected_at,
        file=file,
        current_user=current_user,
    )
    return get_evidence_detail(db, ev.id, current_user)


@router.get("", response_model=EvidenceListResponse)
def list_evidence_items(
    case_id: UUID | None = Query(None, description="Filter by case ID"),
    file_type: str | None = Query(None, description="Filter by MIME type"),
    search: str | None = Query(None, description="Search across evidence number, filename, or source"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    List and search digital evidence. Scoped to assigned cases for Investigators.
    """
    total, items = service_list_evidence(
        db=db,
        current_user=current_user,
        case_id=case_id,
        file_type=file_type,
        search=search,
        skip=skip,
        limit=limit,
    )
    return {"total": total, "items": items}


@router.get("/{evidence_id}", response_model=EvidenceResponse)
def get_evidence_item(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve evidence metadata and current custody information.
    """
    return get_evidence_detail(db, evidence_id, current_user)


@router.get("/{evidence_id}/download")
def download_original_evidence(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Download original evidence file from private storage with SHA-256 verified integrity.
    """
    file_bytes, ev = download_evidence(db, evidence_id, current_user)
    media_type = ev.file_type or "application/octet-stream"

    return Response(
        content=file_bytes,
        media_type=media_type,
        headers={
            "Content-Disposition": _content_disposition("attachment", ev.original_filename),
            "X-SHA256-Checksum": ev.sha256_hash,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/{evidence_id}/preview")
def preview_evidence_file(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Preview supported safe evidence types (raster images, PDFs, plain text, videos)
    inline in the browser with SHA-256 integrity verification and security headers.
    Active web types (HTML, SVG) are forced to attachment download as octet-stream.
    """
    file_bytes, ev = preview_evidence(db, evidence_id, current_user)
    media_type = ev.file_type or "application/octet-stream"

    if not storage_service.is_previewable(media_type):
        # Fall back to safe attachment download if preview not supported (e.g., HTML/SVG/binaries)
        return Response(
            content=file_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": _content_disposition("attachment", ev.original_filename),
                "X-SHA256-Checksum": ev.sha256_hash,
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    return Response(
        content=file_bytes,
        media_type=media_type,
        headers={
            "Content-Disposition": _content_disposition("inline", ev.original_filename),
            "X-SHA256-Checksum": ev.sha256_hash,
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": (
                "default-src 'none'; "
                "style-src 'unsafe-inline'; "
                "img-src 'self' data: blob:; "
                "media-src 'self' blob:; "
                "frame-ancestors 'self'"
            ),
            "Cache-Control": "no-store",
        },
    )


@router.post("/{evidence_id}/examine-download")
def download_mismatched_evidence_for_examination(
    evidence_id: UUID,
    payload: ForensicExaminationRequest,
    current_user: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only endpoint to retrieve genuinely mismatched evidence for
    forensic examination. Requires AAL2 MFA, an examination reason, and a verified
    SHA-256 mismatch; commits an audit event before releasing bytes.
    """
    file_bytes, ev, computed_hash = examine_mismatched_evidence(
        db=db,
        evidence_id=evidence_id,
        reason=payload.reason,
        current_admin=current_user,
    )
    exam_filename = _examination_filename(ev.original_filename)

    return Response(
        content=file_bytes,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": _content_disposition("attachment", exam_filename),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-Examination-SHA256": computed_hash,
            "X-Registered-SHA256": ev.sha256_hash,
        },
    )


@router.get("/{evidence_id}/hash", response_model=EvidenceHashResponse)
def get_registered_hash(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve authoritative registered SHA-256 hash for an evidence item.
    """
    ev = get_evidence_detail(db, evidence_id, current_user)
    return {
        "evidence_id": ev["id"],
        "evidence_number": ev["evidence_number"],
        "original_filename": ev["original_filename"],
        "sha256_hash": ev["sha256_hash"],
    }


@router.post("/{evidence_id}/verify-stored", response_model=VerificationResultResponse)
def verify_stored_evidence_integrity(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Verification Method A: Access the stored file in private storage, compute SHA-256 on actual bytes,
    compare against the registered hash, and record the result in verification history and audit log.
    """
    return verify_stored_file(db, evidence_id, current_user)


@router.post("/{evidence_id}/verify-upload", response_model=VerificationResultResponse)
def verify_uploaded_evidence_integrity(
    evidence_id: UUID,
    comparison_file: Annotated[UploadFile, File(description="File to compare against registered hash")],
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Verification Method B: Accept comparison file, compute SHA-256 on its bytes, compare against
    the registered hash, and record the result in verification history without overwriting storage.
    """
    return verify_uploaded_file(db, evidence_id, comparison_file, current_user)


@router.get("/{evidence_id}/verification-history", response_model=list[VerificationResultResponse])
def get_evidence_verification_history(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve full verification history for an evidence item.
    """
    return list_verification_history(db, evidence_id, current_user)


@router.post("/{evidence_id}/initialize-archive", response_model=EvidenceResponse)
def initialize_protected_archive(
    evidence_id: UUID,
    local_file: Annotated[UploadFile | None, File(description="Optional locally preserved original file")] = None,
    current_user: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only controlled initialization of the protected archive copy for
    pre-existing evidence records after verifying SHA-256 against the registered hash.
    """
    return initialize_evidence_archive(
        db=db,
        evidence_id=evidence_id,
        local_file=local_file,
        current_admin=current_user,
    )


@router.post("/{evidence_id}/recover", response_model=EvidenceRecoveryResponse)
def recover_original_evidence(
    evidence_id: UUID,
    method: Annotated[str, Form(description="Recovery method: protected_backup or local_original")],
    reason: Annotated[str, Form(description="Reason for evidence recovery")],
    local_file: Annotated[UploadFile | None, File(description="Locally preserved original file when method=local_original")] = None,
    current_user: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only verified evidence recovery from `evidence-archive` or a verified
    local original. Preserves any altered primary object before activating the recovered copy.
    """
    return recover_evidence(
        db=db,
        evidence_id=evidence_id,
        method=method,
        reason=reason,
        local_file=local_file,
        current_admin=current_user,
    )


@router.get("/{evidence_id}/recovery-history", response_model=list[EvidenceRecoveryResponse])
def get_evidence_recovery_history(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve chronological recovery provenance history for an evidence item.
    """
    return list_recovery_history(db, evidence_id, current_user)
