from datetime import datetime
from uuid import UUID
from fastapi import APIRouter, Depends, Query

from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user, require_administrator
from src.database.core import get_db
from src.audit.schemas import AuditLogListResponse, AuditVerificationResponse
from src.audit.service import list_audit_logs, verify_audit_log_chain

router = APIRouter(prefix="/api/audit", tags=["Audit Logs"])


@router.get("", response_model=AuditLogListResponse)
def get_audit_logs(
    actor_id: UUID | None = Query(None, description="Filter by actor user ID"),
    action: str | None = Query(None, description="Filter by action name (e.g. CASE_CREATED)"),
    entity_type: str | None = Query(None, description="Filter by entity type (e.g. CASE, EVIDENCE)"),
    entity_id: UUID | None = Query(None, description="Filter by entity ID"),
    start_date: datetime | None = Query(None, description="Filter logs starting from this timestamp"),
    end_date: datetime | None = Query(None, description="Filter logs up to this timestamp"),
    skip: int = Query(0, ge=0, description="Offset for pagination"),
    limit: int = Query(50, ge=1, le=200, description="Page size limit"),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve audit logs.
    - Administrators receive system-wide audit logs.
    - Investigators receive only activity logs where actor_id matches their own account.
    """
    total, items = list_audit_logs(
        db=db,
        current_user=current_user,
        actor_id=actor_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        start_date=start_date,
        end_date=end_date,
        skip=skip,
        limit=limit,
    )
    return {"total": total, "items": items}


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
