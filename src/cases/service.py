from datetime import datetime, timezone
from uuid import UUID
from fastapi import HTTPException, status
from sqlalchemy import select, func, or_, desc, update
from sqlalchemy.orm import Session, selectinload
from sqlalchemy.exc import IntegrityError

from src.entities.models import Case, CaseAssignment, CaseNote, Profile
from src.audit.service import record_audit
from src.cases.schemas import (
    CaseCreate,
    CaseUpdate,
    CaseStatusUpdate,
    CaseNoteCreate,
)


def create_case(db: Session, case_data: CaseCreate, current_admin: dict) -> Case:
    new_case = Case(
        case_number=case_data.case_number.strip(),
        title=case_data.title.strip(),
        description=case_data.description.strip() if case_data.description else None,
        created_by=current_admin["id"],
        status="open",
    )
    db.add(new_case)
    try:
        db.flush()
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="CASE_CREATED",
            entity_type="CASE",
            entity_id=new_case.id,
            details={
                "case_number": new_case.case_number,
                "title": new_case.title,
            },
        )
        db.commit()
        db.refresh(new_case)
        return new_case
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Case number already exists",
        )


def list_cases(
    db: Session,
    current_user: dict,
    search: str | None = None,
    case_status: str | None = None,
    skip: int = 0,
    limit: int = 50,
) -> tuple[int, list[Case]]:
    query = select(Case).options(
        selectinload(Case.assignments).selectinload(CaseAssignment.investigator)
    )

    # Scoping: Investigators only see assigned cases
    if current_user.get("role") != "administrator":
        query = query.join(CaseAssignment, Case.id == CaseAssignment.case_id).where(
            CaseAssignment.investigator_id == current_user["id"]
        )

    if search:
        pattern = f"%{search.strip()}%"
        query = query.where(
            or_(
                Case.case_number.ilike(pattern),
                Case.title.ilike(pattern),
                Case.description.ilike(pattern),
            )
        )

    if case_status:
        query = query.where(Case.status == case_status.lower())

    total_query = select(func.count()).select_from(query.subquery())
    total = db.scalar(total_query) or 0

    cases = db.execute(
        query.order_by(desc(Case.created_at)).offset(skip).limit(limit)
    ).scalars().all()

    return total, list(cases)


def get_case(db: Session, case_id: UUID, current_user: dict) -> Case:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )

    # Scoping check for investigators
    if current_user.get("role") != "administrator":
        is_assigned = db.scalar(
            select(func.count()).select_from(CaseAssignment).where(
                CaseAssignment.case_id == case_id,
                CaseAssignment.investigator_id == current_user["id"],
            )
        )
        if not is_assigned:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Case not found",
            )

    return case


def get_case_detail(db: Session, case_id: UUID, current_user: dict) -> dict:
    case = get_case(db, case_id, current_user)

    # Get assigned investigators
    assignments = db.execute(
        select(
            CaseAssignment.investigator_id,
            Profile.full_name,
            CaseAssignment.assigned_by,
            CaseAssignment.assigned_at,
        )
        .join(Profile, CaseAssignment.investigator_id == Profile.id)
        .where(CaseAssignment.case_id == case_id)
        .order_by(CaseAssignment.assigned_at.asc())
    ).mappings().all()

    case_dict = {
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "status": case.status,
        "created_by": case.created_by,
        "created_at": case.created_at,
        "updated_at": case.updated_at,
        "assigned_investigators": [dict(a) for a in assignments],
    }
    return case_dict


CLOSED_CASE_DETAIL = "Case is closed. Reopen the case before making changes."


def ensure_case_open(case: Case) -> None:
    if (case.status or "").lower() == "closed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=CLOSED_CASE_DETAIL,
        )


def update_case(
    db: Session,
    case_id: UUID,
    update_data: CaseUpdate,
    current_admin: dict,
) -> Case:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )
    ensure_case_open(case)

    changes = {}
    if update_data.title is not None and update_data.title.strip() != case.title:
        changes["old_title"] = case.title
        changes["new_title"] = update_data.title.strip()
        case.title = update_data.title.strip()

    if update_data.description is not None and update_data.description != case.description:
        changes["old_description"] = case.description
        changes["new_description"] = update_data.description
        case.description = update_data.description

    if changes:
        case.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="CASE_UPDATED",
            entity_type="CASE",
            entity_id=case.id,
            details=changes,
        )
        db.commit()
        db.refresh(case)

    return case


def transition_case_to_in_progress_if_open(
    db: Session,
    case_id: UUID,
    actor_id: UUID,
    trigger: str,
) -> bool:
    """Atomically transition a case from 'open' to 'in_progress' on first investigative activity."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    result = db.execute(
        update(Case)
        .where(Case.id == case_id, Case.status == "open")
        .values(status="in_progress", updated_at=now)
    )
    if (result.rowcount or 0) > 0:
        record_audit(
            db=db,
            actor_id=actor_id,
            action="CASE_STATUS_CHANGED",
            entity_type="CASE",
            entity_id=case_id,
            details={
                "old_status": "open",
                "new_status": "in_progress",
                "trigger": trigger,
            },
        )
        return True
    return False


def update_case_status(
    db: Session,
    case_id: UUID,
    status_data: CaseStatusUpdate,
    current_admin: dict,
) -> Case:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )

    if current_admin.get("role") != "administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can change case status",
        )

    if status_data.status == "open" and case.status != "open":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cases cannot be manually reverted to Open. Reopening a closed case sets its status to In Progress.",
        )

    if case.status != status_data.status:
        old_status = case.status
        case.status = status_data.status
        case.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)

        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="CASE_STATUS_CHANGED",
            entity_type="CASE",
            entity_id=case.id,
            details={"old_status": old_status, "new_status": case.status},
        )
        db.commit()
        db.refresh(case)

    return case


def assign_investigator(
    db: Session,
    case_id: UUID,
    investigator_id: UUID,
    current_admin: dict,
) -> dict:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )
    ensure_case_open(case)

    investigator = db.get(Profile, investigator_id)
    if not investigator or not investigator.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Investigator user not found or inactive",
        )

    if investigator.role != "investigator":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Selected user is not an investigator",
        )

    # Check already assigned
    existing = db.execute(
        select(CaseAssignment).where(
            CaseAssignment.case_id == case_id,
            CaseAssignment.investigator_id == investigator_id,
        )
    ).scalar_one_or_none()

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Investigator is already assigned to this case",
        )

    assignment = CaseAssignment(
        case_id=case_id,
        investigator_id=investigator_id,
        assigned_by=current_admin["id"],
    )
    db.add(assignment)
    record_audit(
        db=db,
        actor_id=current_admin["id"],
        action="INVESTIGATOR_ASSIGNED",
        entity_type="CASE",
        entity_id=case_id,
        details={
            "investigator_id": str(investigator_id),
            "investigator_name": investigator.full_name,
        },
    )
    db.commit()

    return {
        "case_id": case_id,
        "investigator_id": investigator_id,
        "full_name": investigator.full_name,
        "assigned_by": current_admin["id"],
        "assigned_at": assignment.assigned_at,
    }


def unassign_investigator(
    db: Session,
    case_id: UUID,
    investigator_id: UUID,
    current_admin: dict,
) -> None:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )
    ensure_case_open(case)

    assignment = db.execute(
        select(CaseAssignment).where(
            CaseAssignment.case_id == case_id,
            CaseAssignment.investigator_id == investigator_id,
        )
    ).scalar_one_or_none()

    if not assignment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigator is not assigned to this case",
        )

    db.delete(assignment)
    record_audit(
        db=db,
        actor_id=current_admin["id"],
        action="INVESTIGATOR_UNASSIGNED",
        entity_type="CASE",
        entity_id=case_id,
        details={"investigator_id": str(investigator_id)},
    )
    db.commit()


def list_case_assignments(
    db: Session,
    case_id: UUID,
    current_user: dict,
) -> list[dict]:
    get_case(db, case_id, current_user)

    assignments = db.execute(
        select(
            CaseAssignment.investigator_id,
            Profile.full_name,
            CaseAssignment.assigned_by,
            CaseAssignment.assigned_at,
        )
        .join(Profile, CaseAssignment.investigator_id == Profile.id)
        .where(CaseAssignment.case_id == case_id)
        .order_by(CaseAssignment.assigned_at.asc())
    ).mappings().all()

    return [dict(a) for a in assignments]


def add_case_note(
    db: Session,
    case_id: UUID,
    note_data: CaseNoteCreate,
    current_user: dict,
) -> CaseNote:
    # Ensure authorization and case is open
    case = get_case(db, case_id, current_user)
    ensure_case_open(case)

    note = CaseNote(
        case_id=case_id,
        author_id=current_user["id"],
        content=note_data.content.strip(),
    )
    try:
        db.add(note)
        db.flush()
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="CASE_NOTE_ADDED",
            entity_type="CASE",
            entity_id=case_id,
            details={
                "note_id": str(note.id),
                "case_id": str(case_id),
            },
        )
        transition_case_to_in_progress_if_open(
            db=db,
            case_id=case_id,
            actor_id=current_user["id"],
            trigger="case_note_added",
        )
        db.commit()
        db.refresh(note)
        return note
    except Exception:
        db.rollback()
        raise


def list_case_notes(
    db: Session,
    case_id: UUID,
    current_user: dict,
) -> list[dict]:
    get_case(db, case_id, current_user)

    notes = db.execute(
        select(
            CaseNote.id,
            CaseNote.case_id,
            CaseNote.author_id,
            Profile.full_name.label("author_name"),
            CaseNote.content,
            CaseNote.created_at,
        )
        .join(Profile, CaseNote.author_id == Profile.id)
        .where(CaseNote.case_id == case_id)
        .order_by(desc(CaseNote.created_at))
    ).mappings().all()

    return [dict(n) for n in notes]


def get_case_note(
    db: Session,
    note_id: UUID,
    current_user: dict,
) -> dict:
    note_row = db.execute(
        select(
            CaseNote.id,
            CaseNote.case_id,
            CaseNote.author_id,
            Profile.full_name.label("author_name"),
            CaseNote.content,
            CaseNote.created_at,
        )
        .join(Profile, CaseNote.author_id == Profile.id)
        .where(CaseNote.id == note_id)
    ).mappings().first()

    if not note_row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case note not found",
        )

    # Check case access
    get_case(db, note_row["case_id"], current_user)
    return dict(note_row)
