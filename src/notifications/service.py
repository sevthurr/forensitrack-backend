from collections import defaultdict
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID
from fastapi import HTTPException, status
from sqlalchemy import exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from src.cases.service import get_case
from src.evidence.service import get_evidence
from src.entities.models import (
    AuditLog,
    CaseAssignment,
    CaseNote,
    CustodyTransfer,
    Evidence,
    Profile,
    UserEntityNotificationCursor,
    UserNotificationCursor,
    VerificationHistory,
    utc_now,
)

CASE_TABS: tuple[Literal["overview", "evidence", "custody", "notes"], ...] = (
    "overview",
    "evidence",
    "custody",
    "notes",
)


def _normalize_utc_naive(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _default_baseline(db: Session, user_id: UUID, is_admin: bool) -> datetime:
    profile = db.get(Profile, user_id)
    if profile:
        if not is_admin:
            return _normalize_utc_naive(profile.created_at)
        return _normalize_utc_naive(profile.onboarding_completed_at or profile.created_at)
    return utc_now()


def get_notification_indicators(db: Session, current_user: dict) -> dict:
    user_id = current_user["id"]
    is_admin = current_user.get("role") == "administrator"
    server_now = utc_now()
    baseline = _default_baseline(db, user_id, is_admin)

    # 1. Load section cursors in a single query
    section_cursors: dict[str, datetime] = {}
    for nav_section, last_read_at in db.execute(
        select(
            UserNotificationCursor.nav_section,
            UserNotificationCursor.last_read_at,
        ).where(UserNotificationCursor.user_id == user_id)
    ).all():
        section_cursors[nav_section] = _normalize_utc_naive(last_read_at)

    cases_since = section_cursors.get("cases", baseline)
    evidence_since = section_cursors.get("evidence", baseline)

    # 2. Load all per-entity cursors in a single query
    case_cursors: dict[tuple[UUID, str], datetime] = {}
    ev_cursors: dict[UUID, datetime] = {}
    for entity_type, entity_id, sub_key, last_read_at in db.execute(
        select(
            UserEntityNotificationCursor.entity_type,
            UserEntityNotificationCursor.entity_id,
            UserEntityNotificationCursor.sub_key,
            UserEntityNotificationCursor.last_read_at,
        ).where(UserEntityNotificationCursor.user_id == user_id)
    ).all():
        ts = _normalize_utc_naive(last_read_at)
        if entity_type == "case":
            case_cursors[(entity_id, sub_key)] = ts
        elif entity_type == "evidence" and sub_key == "overview":
            ev_cursors[entity_id] = ts

    # 3. For investigators, load all assigned cases once
    assigned_rows: list[tuple[UUID, UUID, datetime]] = []
    assigned_at_by_case: dict[UUID, datetime] = {}
    assigned_case_ids: set[UUID] | None = None
    if not is_admin:
        for cid, assigned_by, assigned_at in db.execute(
            select(
                CaseAssignment.case_id,
                CaseAssignment.assigned_by,
                CaseAssignment.assigned_at,
            ).where(CaseAssignment.investigator_id == user_id)
        ).all():
            norm_at = _normalize_utc_naive(assigned_at)
            assigned_rows.append((cid, assigned_by, norm_at))
            assigned_at_by_case[cid] = norm_at
        assigned_case_ids = set(assigned_at_by_case.keys())
        if not assigned_case_ids:
            return {
                "cases": False,
                "evidence": False,
                "unread_cases": {},
                "unread_evidence": [],
                "unread_case_evidence": [],
                "unread_custody": [],
                "unread_notes": [],
                "server_time": server_now,
            }

    def case_tab_since(cid: UUID, tab: str) -> datetime:
        if (cid, tab) in case_cursors:
            return case_cursors[(cid, tab)]
        if not is_admin and tab != "overview" and cid in assigned_at_by_case:
            return max(baseline, assigned_at_by_case[cid])
        return baseline

    def ev_since(eid: UUID, cid: UUID | None = None) -> datetime:
        if eid in ev_cursors:
            return ev_cursors[eid]
        if not is_admin and cid is not None and cid in assigned_at_by_case:
            return max(baseline, assigned_at_by_case[cid])
        return baseline

    def case_ev_since(cid: UUID, eid: UUID) -> datetime:
        tab_ts = case_tab_since(cid, "evidence")
        if eid in ev_cursors:
            return max(tab_ts, ev_cursors[eid])
        return tab_ts

    def case_custody_since(cid: UUID, eid: UUID) -> datetime:
        tab_ts = case_tab_since(cid, "custody")
        if eid in ev_cursors:
            return max(tab_ts, ev_cursors[eid])
        return tab_ts

    all_cutoffs = [baseline, cases_since, evidence_since]
    all_cutoffs.extend(case_cursors.values())
    all_cutoffs.extend(ev_cursors.values())
    min_cutoff = min(all_cutoffs)

    unread_cases: dict[UUID, set[str]] = defaultdict(set)
    unread_evidence_ids: set[UUID] = set()
    unread_case_evidence_ids: set[UUID] = set()
    unread_custody_ids: set[UUID] = set()
    unread_note_ids: set[UUID] = set()
    sidebar_cases_unread = False
    sidebar_evidence_unread = False

    # 4. Overview: Investigator assignments (already in memory)
    if not is_admin:
        for cid, assigned_by, norm_at in assigned_rows:
            if assigned_by != user_id:
                if norm_at > case_tab_since(cid, "overview"):
                    unread_cases[cid].add("overview")
                if norm_at > cases_since:
                    sidebar_cases_unread = True

    # 5. Overview: Case status/archive audit events
    case_actions = (
        ["CASE_STATUS_CHANGED"]
        if is_admin
        else ["CASE_STATUS_CHANGED", "CASE_ARCHIVED", "CASE_UNARCHIVED"]
    )
    case_audit_q = select(AuditLog.entity_id, AuditLog.created_at).where(
        AuditLog.created_at > min_cutoff,
        AuditLog.entity_type == "CASE",
        AuditLog.entity_id.is_not(None),
        AuditLog.action.in_(case_actions),
        or_(AuditLog.actor_id.is_(None), AuditLog.actor_id != user_id),
    )
    if assigned_case_ids is not None:
        case_audit_q = case_audit_q.where(AuditLog.entity_id.in_(assigned_case_ids))
    for cid, created_at in db.execute(case_audit_q).all():
        if not cid:
            continue
        ts = _normalize_utc_naive(created_at)
        if ts > case_tab_since(cid, "overview"):
            unread_cases[cid].add("overview")
        if ts > cases_since:
            sidebar_cases_unread = True

    # 6. Case Notes
    notes_q = select(CaseNote.id, CaseNote.case_id, CaseNote.created_at).where(
        CaseNote.created_at > min_cutoff,
        CaseNote.author_id != user_id,
    )
    if assigned_case_ids is not None:
        notes_q = notes_q.where(CaseNote.case_id.in_(assigned_case_ids))
    for nid, cid, created_at in db.execute(notes_q).all():
        ts = _normalize_utc_naive(created_at)
        if ts > case_tab_since(cid, "notes"):
            unread_cases[cid].add("notes")
            unread_note_ids.add(nid)
        if ts > cases_since and (is_admin or ts > assigned_at_by_case[cid]):
            sidebar_cases_unread = True

    # 7. Evidence registrations
    ev_q = select(Evidence.id, Evidence.case_id, Evidence.created_at).where(
        Evidence.created_at > min_cutoff,
        Evidence.registered_by != user_id,
    )
    if assigned_case_ids is not None:
        ev_q = ev_q.where(Evidence.case_id.in_(assigned_case_ids))
    for eid, cid, created_at in db.execute(ev_q).all():
        ts = _normalize_utc_naive(created_at)
        if ts > case_ev_since(cid, eid):
            unread_cases[cid].add("evidence")
            unread_case_evidence_ids.add(eid)
        if ts > ev_since(eid, cid):
            unread_evidence_ids.add(eid)
        if is_admin or ts > assigned_at_by_case[cid]:
            if ts > cases_since:
                sidebar_cases_unread = True
            if ts > evidence_since:
                sidebar_evidence_unread = True

    # 8. Custody transfers
    xfer_q = (
        select(
            CustodyTransfer.id,
            CustodyTransfer.evidence_id,
            Evidence.case_id,
            CustodyTransfer.transferred_at,
        )
        .join(Evidence, CustodyTransfer.evidence_id == Evidence.id)
        .where(
            CustodyTransfer.transferred_at > min_cutoff,
            CustodyTransfer.event_type == "TRANSFER",
            CustodyTransfer.transferred_by != user_id,
        )
    )
    if not is_admin:
        xfer_q = xfer_q.where(
            CustodyTransfer.to_custodian == user_id,
            Evidence.case_id.in_(assigned_case_ids),
        )
    for tid, eid, cid, transferred_at in db.execute(xfer_q).all():
        ts = _normalize_utc_naive(transferred_at)
        if ts > case_custody_since(cid, eid):
            unread_cases[cid].add("custody")
            unread_custody_ids.add(tid)
        if ts > ev_since(eid, cid):
            unread_evidence_ids.add(eid)
        if is_admin or ts > assigned_at_by_case[cid]:
            if ts > cases_since:
                sidebar_cases_unread = True
            if ts > evidence_since:
                sidebar_evidence_unread = True

    # 9. Admin-only: integrity mismatches & verification failures
    if is_admin:
        for eid, cid, verified_at in db.execute(
            select(Evidence.id, Evidence.case_id, VerificationHistory.verified_at)
            .join(Evidence, VerificationHistory.evidence_id == Evidence.id)
            .where(
                VerificationHistory.verified_at > min_cutoff,
                VerificationHistory.is_match.is_(False),
                VerificationHistory.verified_by != user_id,
            )
        ).all():
            ts = _normalize_utc_naive(verified_at)
            if ts > case_ev_since(cid, eid):
                unread_cases[cid].add("evidence")
                unread_case_evidence_ids.add(eid)
            if ts > ev_since(eid):
                unread_evidence_ids.add(eid)
            if ts > cases_since:
                sidebar_cases_unread = True
            if ts > evidence_since:
                sidebar_evidence_unread = True

        for eid, cid, created_at in db.execute(
            select(Evidence.id, Evidence.case_id, AuditLog.created_at)
            .join(Evidence, AuditLog.entity_id == Evidence.id)
            .where(
                AuditLog.created_at > min_cutoff,
                AuditLog.entity_type == "EVIDENCE",
                AuditLog.action.in_(["EVIDENCE_INTEGRITY_MISMATCH", "EVIDENCE_VERIFICATION_FAILED"]),
                or_(AuditLog.actor_id.is_(None), AuditLog.actor_id != user_id),
            )
        ).all():
            ts = _normalize_utc_naive(created_at)
            if ts > case_ev_since(cid, eid):
                unread_cases[cid].add("evidence")
                unread_case_evidence_ids.add(eid)
            if ts > ev_since(eid):
                unread_evidence_ids.add(eid)
            if ts > cases_since:
                sidebar_cases_unread = True
            if ts > evidence_since:
                sidebar_evidence_unread = True

    unread_cases_map = {
        str(cid): [t for t in CASE_TABS if t in tabs]
        for cid, tabs in unread_cases.items()
        if tabs
    }
    return {
        "cases": bool(unread_cases_map) and sidebar_cases_unread,
        "evidence": bool(unread_evidence_ids) and sidebar_evidence_unread,
        "unread_cases": unread_cases_map,
        "unread_evidence": sorted(str(eid) for eid in unread_evidence_ids),
        "unread_case_evidence": sorted(str(eid) for eid in unread_case_evidence_ids),
        "unread_custody": sorted(str(tid) for tid in unread_custody_ids),
        "unread_notes": sorted(str(nid) for nid in unread_note_ids),
        "server_time": server_now,
    }


def mark_section_read(
    db: Session,
    nav_section: Literal["cases", "evidence"],
    current_user: dict,
    *,
    entity_id: UUID | None = None,
    tab: Literal["overview", "evidence", "custody", "notes"] | None = None,
    read_up_to: datetime | None = None,
) -> dict:
    user_id = current_user["id"]
    server_now = utc_now()
    effective_time = (
        min(_normalize_utc_naive(read_up_to), server_now)
        if read_up_to is not None
        else server_now
    )
    dialect_name = db.bind.dialect.name if db.bind is not None else ""

    if entity_id is not None:
        if nav_section == "cases":
            get_case(db, entity_id, current_user)
            entity_type = "case"
            sub_key = tab or "overview"
        else:
            get_evidence(db, entity_id, current_user)
            entity_type = "evidence"
            sub_key = "overview"

        if dialect_name == "postgresql":
            stmt = (
                pg_insert(UserEntityNotificationCursor)
                .values(
                    user_id=user_id,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    sub_key=sub_key,
                    last_read_at=effective_time,
                )
                .on_conflict_do_update(
                    index_elements=["user_id", "entity_type", "entity_id", "sub_key"],
                    set_={
                        "last_read_at": func.greatest(
                            UserEntityNotificationCursor.last_read_at,
                            effective_time,
                        )
                    },
                )
            )
            db.execute(stmt)
        else:
            existing = db.get(
                UserEntityNotificationCursor,
                (user_id, entity_type, entity_id, sub_key),
            )
            if existing is None:
                db.add(
                    UserEntityNotificationCursor(
                        user_id=user_id,
                        entity_type=entity_type,
                        entity_id=entity_id,
                        sub_key=sub_key,
                        last_read_at=effective_time,
                    )
                )
            elif effective_time > _normalize_utc_naive(existing.last_read_at):
                existing.last_read_at = effective_time

        db.commit()
        persisted = db.get(
            UserEntityNotificationCursor,
            (user_id, entity_type, entity_id, sub_key),
        )
        return {
            "nav_section": nav_section,
            "entity_id": entity_id,
            "tab": sub_key,
            "last_read_at": persisted.last_read_at if persisted else effective_time,
        }

    if tab is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="entity_id is required when marking a specific tab as read.",
        )

    if dialect_name == "postgresql":
        stmt = (
            pg_insert(UserNotificationCursor)
            .values(
                user_id=user_id,
                nav_section=nav_section,
                last_read_at=effective_time,
            )
            .on_conflict_do_update(
                index_elements=["user_id", "nav_section"],
                set_={
                    "last_read_at": func.greatest(
                        UserNotificationCursor.last_read_at,
                        effective_time,
                    )
                },
            )
        )
        db.execute(stmt)
    else:
        existing = db.get(UserNotificationCursor, (user_id, nav_section))
        if existing is None:
            db.add(
                UserNotificationCursor(
                    user_id=user_id,
                    nav_section=nav_section,
                    last_read_at=effective_time,
                )
            )
        elif effective_time > _normalize_utc_naive(existing.last_read_at):
            existing.last_read_at = effective_time

    db.commit()
    persisted = db.get(UserNotificationCursor, (user_id, nav_section))
    return {
        "nav_section": nav_section,
        "entity_id": None,
        "tab": None,
        "last_read_at": persisted.last_read_at if persisted else effective_time,
    }
