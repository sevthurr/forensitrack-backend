from datetime import datetime
from typing import Literal
from uuid import UUID
from fastapi import APIRouter, Depends, Query, Request, Response

from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user, require_administrator
from src.database.core import get_db
from src.rate_limiting import limiter
from src.audit.schemas import (
    AuditArchiveRequest,
    AuditArchiveResponse,
    AuditLogListResponse,
    AuditReportRequest,
    AuditVerificationResponse,
)
from src.audit.service import archive_audit_logs, list_audit_logs, verify_audit_log_chain
from src.reports.service import generate_audit_pdf_report

router = APIRouter(prefix="/api/audit", tags=["Audit Logs"])


@router.get("", response_model=AuditLogListResponse)
def get_audit_logs(
    actor_id: UUID | None = Query(None, description="Filter by actor user ID"),
    action: str | None = Query(None, description="Filter by action name (e.g. CASE_CREATED)"),
    entity_type: str | None = Query(None, description="Filter by entity type (e.g. CASE, EVIDENCE)"),
    entity_id: UUID | None = Query(None, description="Filter by entity ID"),
    category: str | None = Query(None, description="Filter by action category (security, case, evidence, verification, custody, user)"),
    search: str | None = Query(None, max_length=200, description="Case-insensitive search across action, actor, IDs, and details"),
    start_date: datetime | None = Query(None, description="Filter logs starting from this timestamp (UTC)"),
    end_date: datetime | None = Query(None, description="Filter logs up to this timestamp (UTC)"),
    sort_order: Literal["desc", "asc"] = Query("desc", description="Sort direction by timestamp"),
    skip: int = Query(0, ge=0, description="Offset for pagination"),
    limit: int = Query(50, ge=1, le=200, description="Page size limit"),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve unarchived audit logs.
    - Administrators receive system-wide unarchived audit logs.
    - Investigators receive only unarchived activity logs where actor_id matches their own account.
    """
    total, items = list_audit_logs(
        db=db,
        current_user=current_user,
        actor_id=actor_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        category=category,
        search=search,
        archive_scope="recent",
        start_date=start_date,
        end_date=end_date,
        sort_order=sort_order,
        skip=skip,
        limit=limit,
    )
    return {"total": total, "items": items}


@router.post("/archive", response_model=AuditArchiveResponse)
def archive_logs_before_date(
    payload: AuditArchiveRequest,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only action to mark unarchived audit logs created before
    payload.cutoff_date (00:00:00 UTC) as archived via public.audit_log_archives.
    """
    return archive_audit_logs(
        db=db,
        cutoff_date=payload.cutoff_date,
        current_admin=current_admin,
    )


@router.post("/report/pdf")
@limiter.limit("5/minute")
def export_audit_report_pdf(
    request: Request,
    payload: AuditReportRequest,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only endpoint to generate a compact landscape A4 PDF Audit Activity Report.
    """
    pdf_bytes, _ = generate_audit_pdf_report(
        db=db,
        current_admin=current_admin,
        include_recent=payload.include_recent,
        include_archived=payload.include_archived,
        use_date_range=payload.use_date_range,
        start_date=payload.start_date,
        end_date=payload.end_date,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="ForensiTrack_Audit_Report.pdf"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/verify", response_model=AuditVerificationResponse)
def verify_audit_integrity(
    checkpoint_sequence: int | None = Query(None, ge=1, description="Previously saved trusted checkpoint sequence number"),
    checkpoint_hash: str | None = Query(None, min_length=64, max_length=64, description="Previously saved trusted checkpoint SHA-256 hash"),
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only read-only cryptographic verification of the audit log SHA-256 hash chain.
    Optionally compares the current chain against a previously saved external checkpoint.
    """
    return verify_audit_log_chain(
        db=db,
        checkpoint_sequence=checkpoint_sequence,
        checkpoint_hash=checkpoint_hash,
    )
