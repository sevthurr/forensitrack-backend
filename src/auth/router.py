from typing import Annotated, Literal

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from src.auth.dependencies import (
    get_current_user,
    require_administrator,
    require_investigator,
)
from src.audit.service import record_audit
from src.database.core import get_db

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class AuthAuditEvent(BaseModel):
    event: Literal["USER_LOGIN", "USER_LOGOUT", "PASSWORD_CHANGED"]


@router.get("/me")
def get_my_profile(
    current_user: Annotated[dict, Depends(get_current_user)]
):
    return current_user


@router.get("/admin-check")
def admin_check(
    current_user: Annotated[dict, Depends(require_administrator)]
):
    return {
        "message": "Administrator access granted",
        "role": current_user["role"]
    }


@router.get("/investigator-check")
def investigator_check(
    current_user: Annotated[dict, Depends(require_investigator)]
):
    return {
        "message": "Investigator access granted",
        "role": current_user["role"]
    }


@router.post("/audit-event", status_code=status.HTTP_204_NO_CONTENT)
def log_auth_event(
    payload: AuthAuditEvent,
    current_user: Annotated[dict, Depends(get_current_user)],
    db: Session = Depends(get_db),
):
    record_audit(
        db=db,
        actor_id=current_user["id"],
        action=payload.event,
        entity_type="AUTH",
        entity_id=current_user["id"],
        details={"role": current_user.get("role")},
    )
    db.commit()
