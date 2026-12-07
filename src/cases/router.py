from uuid import UUID
from typing import Annotated, Literal
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user, require_administrator
from src.database.core import get_db
from src.cases.schemas import (
    CaseArchiveRequest,
    CaseCreate,
    CaseNextNumberResponse,
    CaseUpdate,
    CaseStatusUpdate,
    CaseAssignmentCreate,
    CaseResponse,
    CaseDetailResponse,
    CaseListResponse,
    AssignedInvestigatorResponse,
    CaseNoteCreate,
    CaseNoteResponse,
)
from src.cases.service import (
    archive_case as service_archive_case,
    create_case as service_create_case,
    list_cases as service_list_cases,
    get_case_detail,
    preview_next_case_number,
    unarchive_case as service_unarchive_case,
    update_case as service_update_case,
    update_case_status as service_update_case_status,
    assign_investigator as service_assign_investigator,
    unassign_investigator as service_unassign_investigator,
    list_case_assignments,
    add_case_note as service_add_case_note,
    list_case_notes as service_list_case_notes,
    get_case_note as service_get_case_note,
)

router = APIRouter(prefix="/api/cases", tags=["Cases"])


@router.get("/next-number", response_model=CaseNextNumberResponse)
def get_next_case_number(
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """Preview the next unique case number across active and archived cases."""
    return {"next_case_number": preview_next_case_number(db)}


@router.post("", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
def create_case(
    case_data: CaseCreate,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Create a new investigation case. Restricted to Administrators.
    """
    return service_create_case(db=db, case_data=case_data, current_admin=current_admin)


@router.get("", response_model=CaseListResponse)
def list_cases(
    search: str | None = Query(None, description="Search cases by number or title"),
    status: str | None = Query(None, description="Filter by status: open, in_progress, closed"),
    archive_filter: Literal["active", "archived", "all"] = Query(
        "active",
        description="Filter by archive state: active (unarchived), archived, or all",
    ),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    List investigation cases. Administrators view all cases.
    Investigators view only cases assigned to them.
    """
    total, items = service_list_cases(
        db=db,
        current_user=current_user,
        search=search,
        case_status=status,
        archive_filter=archive_filter,
        skip=skip,
        limit=limit,
    )
    return {"total": total, "items": items}


@router.get("/notes/{note_id}", response_model=CaseNoteResponse)
def get_single_note(
    note_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve an individual case note by ID (authorized case members).
    """
    return service_get_case_note(db=db, note_id=note_id, current_user=current_user)


@router.get("/{case_id}", response_model=CaseDetailResponse)
def get_case_by_id(
    case_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve case details including assigned investigators.
    """
    return get_case_detail(db=db, case_id=case_id, current_user=current_user)


@router.patch("/{case_id}", response_model=CaseResponse)
def update_case(
    case_id: UUID,
    update_data: CaseUpdate,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Update case title and description (Administrators only).
    """
    return service_update_case(db=db, case_id=case_id, update_data=update_data, current_admin=current_admin)


@router.patch("/{case_id}/status", response_model=CaseResponse)
def update_case_status(
    case_id: UUID,
    status_data: CaseStatusUpdate,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Update case status (open, in_progress, closed).
    Administrators can set any status; assigned investigators can move an open case to in_progress.
    """
    return service_update_case_status(db=db, case_id=case_id, status_data=status_data, current_admin=current_user)


@router.post("/{case_id}/archive", response_model=CaseResponse)
def archive_case(
    case_id: UUID,
    archive_data: CaseArchiveRequest,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """Archive a closed investigation case with reason and evidence integrity verification."""
    return service_archive_case(
        db=db,
        case_id=case_id,
        archive_data=archive_data,
        current_admin=current_admin,
    )


@router.post("/{case_id}/unarchive", response_model=CaseResponse)
def unarchive_case(
    case_id: UUID,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """Restore an archived case back to Active Cases as Closed (Administrators only)."""
    return service_unarchive_case(db=db, case_id=case_id, current_admin=current_admin)


@router.post("/{case_id}/assignments", response_model=AssignedInvestigatorResponse, status_code=status.HTTP_201_CREATED)
def assign_investigator_to_case(
    case_id: UUID,
    assignment_data: CaseAssignmentCreate,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Assign an investigator to an investigation case (Administrators only).
    """
    return service_assign_investigator(
        db=db,
        case_id=case_id,
        investigator_id=assignment_data.investigator_id,
        current_admin=current_admin,
    )


@router.delete("/{case_id}/assignments/{investigator_id}", status_code=status.HTTP_204_NO_CONTENT)
def unassign_investigator_from_case(
    case_id: UUID,
    investigator_id: UUID,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Unassign an investigator from a case (Administrators only).
    """
    service_unassign_investigator(
        db=db,
        case_id=case_id,
        investigator_id=investigator_id,
        current_admin=current_admin,
    )


@router.get("/{case_id}/assignments", response_model=list[AssignedInvestigatorResponse])
def get_case_assignments(
    case_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    List all investigators assigned to a case.
    """
    return list_case_assignments(db=db, case_id=case_id, current_user=current_user)


@router.post("/{case_id}/notes", response_model=CaseNoteResponse, status_code=status.HTTP_201_CREATED)
def add_note_to_case(
    case_id: UUID,
    note_data: CaseNoteCreate,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Add an append-only case note to an authorized case.
    """
    return service_add_case_note(
        db=db,
        case_id=case_id,
        note_data=note_data,
        current_user=current_user,
    )


@router.get("/{case_id}/notes", response_model=list[CaseNoteResponse])
def get_case_notes(
    case_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    List all notes for an authorized case.
    """
    return service_list_case_notes(db=db, case_id=case_id, current_user=current_user)
