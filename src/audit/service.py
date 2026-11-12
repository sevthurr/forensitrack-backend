from datetime import datetime
from uuid import UUID
from typing import Any
from sqlalchemy import select, func, desc
from sqlalchemy.orm import Session

from src.entities.models import AuditLog, Profile


def record_audit(
    db: Session,
    actor_id: UUID | None,
    action: str,
    entity_type: str,
    entity_id: UUID | None = None,
    details: dict[str, Any] | None = None,
    *,
    _system_authorized: bool = False,
) -> AuditLog:
    """
    Centralized audit logging helper.
    Inserts an immutable audit log record. Does not commit, so that the
    surrounding transaction can commit business changes and audit logs atomically.
    Direct creation of CUSTODY_TRANSFER audit events is restricted to prevent
    arbitrary custody-transfer audit entries through ordinary application calls.
    """
    action_upper = action.upper()
    if action_upper == "CUSTODY_TRANSFER" and not _system_authorized:
        raise ValueError(
            "Direct insertion of CUSTODY_TRANSFER audit events is prohibited. "
            "Custody transfer audit logs must be generated through the authorized custody transfer procedure."
        )

    audit_entry = AuditLog(
        actor_id=actor_id,
        action=action_upper,
        entity_type=entity_type.upper(),
        entity_id=entity_id,
        details=details or {},
    )
    db.add(audit_entry)
    db.flush()
    return audit_entry


def list_audit_logs(
    db: Session,
    actor_id: UUID | None = None,
    action: str | None = None,
    entity_type: str | None = None,
    entity_id: UUID | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    skip: int = 0,
    limit: int = 50,
) -> tuple[int, list[dict]]:
    """
    Retrieves filtered audit logs with actor information for administrators.
    """
    query = (
        select(
            AuditLog.id,
            AuditLog.actor_id,
            Profile.full_name.label("actor_name"),
            AuditLog.action,
            AuditLog.entity_type,
            AuditLog.entity_id,
            AuditLog.details,
            AuditLog.created_at,
        )
        .outerjoin(Profile, AuditLog.actor_id == Profile.id)
    )

    if actor_id:
        query = query.where(AuditLog.actor_id == actor_id)
    if action:
        query = query.where(AuditLog.action == action.upper())
    if entity_type:
        query = query.where(AuditLog.entity_type == entity_type.upper())
    if entity_id:
        query = query.where(AuditLog.entity_id == entity_id)
    if start_date:
        query = query.where(AuditLog.created_at >= start_date)
    if end_date:
        query = query.where(AuditLog.created_at <= end_date)

    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = db.scalar(count_query) or 0

    # Paginate and order by created_at desc
    paged_query = query.order_by(desc(AuditLog.created_at)).offset(skip).limit(limit)
    rows = db.execute(paged_query).mappings().all()

    items = [dict(r) for r in rows]
    return total, items
