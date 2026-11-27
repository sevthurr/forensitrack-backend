from uuid import UUID
from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user
from src.database.core import get_db
from src.custody.schemas import CustodyRecipientResponse, CustodyTransferCreate, CustodyTransferResponse
from src.custody.service import (
    transfer_custody,
    get_evidence_custody_history,
    get_case_custody_history,
    get_eligible_custody_recipients,
)

router = APIRouter(prefix="/api/custody", tags=["Chain of Custody"])


@router.post("/transfer", response_model=CustodyTransferResponse, status_code=status.HTTP_201_CREATED)
def execute_custody_transfer(
    transfer_data: CustodyTransferCreate,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Perform an atomic chain-of-custody transfer.
    - Administrators can transfer evidence for any case.
    - Investigators can ONLY transfer evidence if they are the current designated custodian.
    - Updates evidence.current_custodian atomically and records an immutable custody log.
    """
    return transfer_custody(db=db, transfer_data=transfer_data, current_user=current_user)


@router.get("/evidence/{evidence_id}", response_model=list[CustodyTransferResponse])
def get_evidence_custody(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve chronological chain-of-custody transfer history for a specific evidence item.
    """
    return get_evidence_custody_history(db=db, evidence_id=evidence_id, current_user=current_user)


@router.get("/evidence/{evidence_id}/eligible-recipients", response_model=list[CustodyRecipientResponse])
def list_eligible_recipients(
    evidence_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    List active Administrators and case-assigned Investigators eligible to receive custody,
    excluding the current custodian.
    """
    return get_eligible_custody_recipients(db=db, evidence_id=evidence_id, current_user=current_user)


@router.get("/cases/{case_id}", response_model=list[CustodyTransferResponse])
def get_case_custody(
    case_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve chronological chain-of-custody history across all evidence in an investigation case.
    """
    return get_case_custody_history(db=db, case_id=case_id, current_user=current_user)
