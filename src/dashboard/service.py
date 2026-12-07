from sqlalchemy import select, func, desc, or_
from sqlalchemy.orm import Session

from src.entities.models import Case, CaseAssignment, Evidence, AuditLog, Profile


def get_dashboard_statistics(db: Session, current_user: dict) -> dict:
    is_admin = (current_user.get("role") == "administrator")
    user_id = current_user["id"]

    if is_admin:
        # 1. Active (non-archived) cases by status (Admin: all active cases)
        status_rows = db.execute(
            select(Case.status, func.count(Case.id))
            .where(Case.archived_at.is_(None))
            .group_by(Case.status)
        ).all()
        status_counts = {r[0]: r[1] for r in status_rows}

        total_cases = sum(status_counts.values())
        open_cases = status_counts.get("open", 0)
        in_progress_cases = status_counts.get("in_progress", 0)
        closed_cases = status_counts.get("closed", 0)
        archived_cases = db.scalar(
            select(func.count(Case.id)).where(Case.archived_at.is_not(None))
        ) or 0

        # 2. Evidence counts and group by type
        total_evidence = db.scalar(select(func.count(Evidence.id))) or 0
        type_rows = db.execute(
            select(
                func.coalesce(Evidence.file_type, "application/octet-stream"),
                func.count(Evidence.id),
            ).group_by(Evidence.file_type)
        ).all()
        evidence_by_type = [{"file_type": r[0], "count": r[1]} for r in type_rows]

        # 3. Recent activity (System-wide)
        activity_rows = db.execute(
            select(
                AuditLog.id,
                AuditLog.action,
                AuditLog.entity_type,
                AuditLog.entity_id,
                Profile.full_name.label("actor_name"),
                AuditLog.created_at,
                AuditLog.details,
            )
            .outerjoin(Profile, AuditLog.actor_id == Profile.id)
            .order_by(desc(AuditLog.created_at))
            .limit(10)
        ).mappings().all()

    else:
        # Investigator: Scope to assigned cases
        assigned_case_ids_subquery = (
            select(CaseAssignment.case_id)
            .where(CaseAssignment.investigator_id == user_id)
            .scalar_subquery()
        )

        status_rows = db.execute(
            select(Case.status, func.count(Case.id))
            .where(Case.id.in_(assigned_case_ids_subquery), Case.archived_at.is_(None))
            .group_by(Case.status)
        ).all()
        status_counts = {r[0]: r[1] for r in status_rows}

        total_cases = sum(status_counts.values())
        open_cases = status_counts.get("open", 0)
        in_progress_cases = status_counts.get("in_progress", 0)
        closed_cases = status_counts.get("closed", 0)
        archived_cases = db.scalar(
            select(func.count(Case.id)).where(
                Case.id.in_(assigned_case_ids_subquery),
                Case.archived_at.is_not(None),
            )
        ) or 0

        total_evidence = db.scalar(
            select(func.count(Evidence.id)).where(Evidence.case_id.in_(assigned_case_ids_subquery))
        ) or 0

        type_rows = db.execute(
            select(
                func.coalesce(Evidence.file_type, "application/octet-stream"),
                func.count(Evidence.id),
            )
            .where(Evidence.case_id.in_(assigned_case_ids_subquery))
            .group_by(Evidence.file_type)
        ).all()
        evidence_by_type = [{"file_type": r[0], "count": r[1]} for r in type_rows]

        # Recent activities performed by or relevant to this investigator
        activity_rows = db.execute(
            select(
                AuditLog.id,
                AuditLog.action,
                AuditLog.entity_type,
                AuditLog.entity_id,
                Profile.full_name.label("actor_name"),
                AuditLog.created_at,
                AuditLog.details,
            )
            .outerjoin(Profile, AuditLog.actor_id == Profile.id)
            .where(
                or_(
                    AuditLog.actor_id == user_id,
                    AuditLog.entity_id.in_(assigned_case_ids_subquery),
                )
            )
            .order_by(desc(AuditLog.created_at))
            .limit(10)
        ).mappings().all()

    cases_by_status = [
        {"status": "open", "count": open_cases},
        {"status": "in_progress", "count": in_progress_cases},
        {"status": "closed", "count": closed_cases},
    ]

    recent_activity = [dict(r) for r in activity_rows]

    return {
        "total_cases": total_cases,
        "open_cases": open_cases,
        "in_progress_cases": in_progress_cases,
        "closed_cases": closed_cases,
        "archived_cases": archived_cases,
        "total_evidence": total_evidence,
        "cases_by_status": cases_by_status,
        "evidence_by_type": evidence_by_type,
        "recent_activity": recent_activity,
    }
