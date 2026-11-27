from datetime import datetime, timezone
from uuid import UUID
from fastapi import HTTPException, status
from sqlalchemy import select, text, desc, func
from sqlalchemy.orm import Session, aliased

from src.entities.models import Evidence, CustodyTransfer, Profile, Case, CaseAssignment
from src.audit.service import record_audit
from src.cases.service import ensure_case_open, get_case
from src.evidence.service import get_evidence
from src.custody.schemas import CustodyTransferCreate


def transfer_custody(
    db: Session,
    transfer_data: CustodyTransferCreate,
    current_user: dict,
) -> dict:
    evidence_id = transfer_data.evidence_id
    to_custodian_id = transfer_data.to_custodian
    transfer_reason = transfer_data.transfer_reason.strip()

    # 1. Fetch evidence metadata (PostgreSQL row locking FOR UPDATE is performed
    # inside SECURITY DEFINER public.transfer_evidence_custody, because
    # forensitrack_app lacks UPDATE privilege on public.evidence)
    ev = db.get(Evidence, evidence_id)

    if not ev:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found",
        )

    # 2. Case access authorization and closed-case check
    case = get_case(db, ev.case_id, current_user)
    ensure_case_open(case)

    # 3. Role and custodian authorization:
    # Investigators can ONLY transfer evidence if they are the current custodian!
    if current_user.get("role") != "administrator":
        if ev.current_custodian != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Investigators may only transfer evidence when they are the designated current custodian",
            )

    # 4. Reject transfer to same custodian
    if ev.current_custodian == to_custodian_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target custodian is already the current custodian of this evidence",
        )

    # 5. Validate new custodian profile and case eligibility
    target_profile = db.get(Profile, to_custodian_id)
    if not target_profile or not target_profile.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target custodian is not an active user profile",
        )

    if target_profile.role == "investigator":
        is_assigned = db.scalar(
            select(func.count()).select_from(CaseAssignment).where(
                CaseAssignment.case_id == ev.case_id,
                CaseAssignment.investigator_id == to_custodian_id,
            )
        )
        if not is_assigned:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Target investigator is not assigned to this investigation case",
            )
    elif target_profile.role != "administrator":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target custodian must have role administrator or investigator",
        )

    from_custodian_id = ev.current_custodian

    # 6. Check if PostgreSQL stored procedure exists; otherwise perform atomic update in transaction
    has_sp = False
    if db.bind and db.bind.dialect.name == "postgresql":
        try:
            has_sp = bool(db.execute(
                text("SELECT 1 FROM pg_proc WHERE proname = 'transfer_evidence_custody'")
            ).scalar())
        except Exception:
            has_sp = False

    if has_sp:
        # Call restricted PostgreSQL function
        try:
            transfer_id = db.execute(
                text("""
                    SELECT public.transfer_evidence_custody(
                        :evidence_id,
                        :to_custodian,
                        :transfer_reason,
                        :transferred_by,
                        :expected_from_custodian
                    )
                """),
                {
                    "evidence_id": evidence_id,
                    "to_custodian": to_custodian_id,
                    "transfer_reason": transfer_reason,
                    "transferred_by": current_user["id"],
                    "expected_from_custodian": from_custodian_id,
                },
            ).scalar()
            db.commit()
            transfer_record = db.get(CustodyTransfer, transfer_id)
        except Exception as e:
            db.rollback()
            err_msg = str(getattr(e, "orig", e))
            if "Target investigator is not assigned" in err_msg:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target investigator is not assigned to this investigation case")
            if "New custodian must be different" in err_msg:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target custodian is already the current custodian of this evidence")
            if "Direct updates to evidence are prohibited" in err_msg:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Direct updates to evidence are prohibited")
            if "Transfer reason is required" in err_msg:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Transfer reason is required")
            if "Custodian mismatch" in err_msg:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Custodian mismatch: specified previous custodian does not match current evidence custodian")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Custody transfer failed: {err_msg}")
    else:
        # Atomic database transaction (fallback for SQLite test environment)
        try:
            transfer_record = CustodyTransfer(
                evidence_id=evidence_id,
                event_type="TRANSFER",
                from_custodian=from_custodian_id,
                to_custodian=to_custodian_id,
                transfer_reason=transfer_reason,
                transferred_by=current_user["id"],
            )
            db.add(transfer_record)

            # Update evidence custodian only
            ev.current_custodian = to_custodian_id

            record_audit(
                db=db,
                actor_id=current_user["id"],
                action="CUSTODY_TRANSFER",
                entity_type="EVIDENCE",
                entity_id=evidence_id,
                details={
                    "transfer_id": str(transfer_record.id),
                    "from_custodian": str(from_custodian_id),
                    "to_custodian": str(to_custodian_id),
                    "reason": transfer_reason,
                },
                _system_authorized=True,
            )
            db.commit()
            db.refresh(transfer_record)
        except Exception:
            db.rollback()
            raise

    from_user = db.get(Profile, from_custodian_id)
    by_user = db.get(Profile, current_user["id"])
    collector = db.get(Profile, ev.collected_by)

    return {
        "id": transfer_record.id,
        "evidence_id": evidence_id,
        "evidence_number": ev.evidence_number,
        "event_type": getattr(transfer_record, "event_type", "TRANSFER"),
        "from_custodian": from_custodian_id,
        "from_custodian_name": from_user.full_name if from_user else None,
        "to_custodian": to_custodian_id,
        "to_custodian_name": target_profile.full_name,
        "transfer_reason": transfer_reason,
        "transferred_by": current_user["id"],
        "transferred_by_name": by_user.full_name if by_user else None,
        "transferred_at": transfer_record.transferred_at,
        "collected_at": ev.collected_at,
        "collected_by": ev.collected_by,
        "collected_by_name": collector.full_name if collector else None,
    }


def get_evidence_custody_history(
    db: Session,
    evidence_id: UUID,
    current_user: dict,
) -> list[dict]:
    ev = get_evidence(db, evidence_id, current_user)

    FromProfile = aliased(Profile)
    ToProfile = aliased(Profile)
    ByProfile = aliased(Profile)

    rows = db.execute(
        select(
            CustodyTransfer.id,
            CustodyTransfer.evidence_id,
            CustodyTransfer.event_type,
            CustodyTransfer.from_custodian,
            FromProfile.full_name.label("from_custodian_name"),
            CustodyTransfer.to_custodian,
            ToProfile.full_name.label("to_custodian_name"),
            CustodyTransfer.transfer_reason,
            CustodyTransfer.transferred_by,
            ByProfile.full_name.label("transferred_by_name"),
            CustodyTransfer.transferred_at,
        )
        .outerjoin(FromProfile, CustodyTransfer.from_custodian == FromProfile.id)
        .join(ToProfile, CustodyTransfer.to_custodian == ToProfile.id)
        .join(ByProfile, CustodyTransfer.transferred_by == ByProfile.id)
        .where(CustodyTransfer.evidence_id == evidence_id)
        .order_by(desc(CustodyTransfer.transferred_at))
    ).mappings().all()

    collector = db.get(Profile, ev.collected_by)
    collector_name = collector.full_name if collector else None
    items = []
    for r in rows:
        d = dict(r)
        d["evidence_number"] = ev.evidence_number
        d["collected_at"] = ev.collected_at
        d["collected_by"] = ev.collected_by
        d["collected_by_name"] = collector_name
        items.append(d)

    return items


def get_case_custody_history(
    db: Session,
    case_id: UUID,
    current_user: dict,
) -> list[dict]:
    get_case(db, case_id, current_user)

    FromProfile = aliased(Profile)
    ToProfile = aliased(Profile)
    ByProfile = aliased(Profile)
    CollectorProfile = aliased(Profile)

    rows = db.execute(
        select(
            CustodyTransfer.id,
            CustodyTransfer.evidence_id,
            Evidence.evidence_number,
            Evidence.collected_at,
            Evidence.collected_by,
            CollectorProfile.full_name.label("collected_by_name"),
            CustodyTransfer.event_type,
            CustodyTransfer.from_custodian,
            FromProfile.full_name.label("from_custodian_name"),
            CustodyTransfer.to_custodian,
            ToProfile.full_name.label("to_custodian_name"),
            CustodyTransfer.transfer_reason,
            CustodyTransfer.transferred_by,
            ByProfile.full_name.label("transferred_by_name"),
            CustodyTransfer.transferred_at,
        )
        .join(Evidence, CustodyTransfer.evidence_id == Evidence.id)
        .join(CollectorProfile, Evidence.collected_by == CollectorProfile.id)
        .outerjoin(FromProfile, CustodyTransfer.from_custodian == FromProfile.id)
        .join(ToProfile, CustodyTransfer.to_custodian == ToProfile.id)
        .join(ByProfile, CustodyTransfer.transferred_by == ByProfile.id)
        .where(Evidence.case_id == case_id)
        .order_by(desc(CustodyTransfer.transferred_at))
    ).mappings().all()

    return [dict(r) for r in rows]


def get_eligible_custody_recipients(
    db: Session,
    evidence_id: UUID,
    current_user: dict,
) -> list[dict]:
    """
    Returns active Administrators and active Investigators assigned to the
    evidence's case, excluding the current custodian.
    """
    ev = get_evidence(db, evidence_id, current_user)

    assigned_inv_ids = select(CaseAssignment.investigator_id).where(
        CaseAssignment.case_id == ev.case_id
    )

    rows = db.execute(
        select(
            Profile.id,
            Profile.full_name,
            Profile.role,
        )
        .where(
            Profile.is_active.is_(True),
            Profile.id != ev.current_custodian,
            (Profile.role == "administrator")
            | ((Profile.role == "investigator") & Profile.id.in_(assigned_inv_ids)),
        )
        .order_by(Profile.full_name.asc())
    ).mappings().all()

    return [dict(r) for r in rows]
