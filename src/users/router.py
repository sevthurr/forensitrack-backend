from uuid import UUID
from typing import Annotated
from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user, require_administrator
from src.database.core import get_db
from src.rate_limiting import limiter
from src.users.schemas import (
    UserCreate,
    UserUpdate,
    UserStatusUpdate,
    UserProfileUpdate,
    UserResponse,
    UserListResponse,
)
from src.users.service import (
    list_users,
    get_user_by_id,
    create_user_account,
    resend_user_invitation,
    reset_user_mfa,
    update_user,
    update_user_status,
    update_self_profile,
)

router = APIRouter(prefix="/api/users", tags=["Users"])


@router.get("", response_model=UserListResponse)
def get_users_list(
    search: str | None = Query(None, description="Search by full name"),
    role: str | None = Query(None, description="Filter by role: administrator or investigator"),
    is_active: bool | None = Query(None, description="Filter by active status"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    total, items = list_users(
        db=db,
        search=search,
        role=role,
        is_active=is_active,
        skip=skip,
        limit=limit,
    )
    return {"total": total, "items": items}


@router.get("/profile/me", response_model=UserResponse)
def get_current_profile(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_user_by_id(db, current_user["id"])


@router.patch("/profile/me", response_model=UserResponse)
def update_current_profile(
    profile_data: UserProfileUpdate,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return update_self_profile(db, profile_data, current_user)


@router.get("/{user_id}", response_model=UserResponse)
def get_user_details(
    user_id: UUID,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    return get_user_by_id(db, user_id)


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_new_user(
    user_data: UserCreate,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    return create_user_account(db, user_data, current_admin)


@router.post("/{user_id}/resend-invite", response_model=UserResponse)
@limiter.limit("5/minute")
def resend_invitation(
    request: Request,
    user_id: UUID,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    return resend_user_invitation(db, user_id, current_admin)


@router.post("/{user_id}/reset-mfa", response_model=UserResponse)
@limiter.limit("5/minute")
def admin_reset_user_mfa(
    request: Request,
    user_id: UUID,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    return reset_user_mfa(db, user_id, current_admin)


@router.patch("/{user_id}", response_model=UserResponse)
def modify_user(
    user_id: UUID,
    update_data: UserUpdate,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    return update_user(db, user_id, update_data, current_admin)


@router.patch("/{user_id}/status", response_model=UserResponse)
def modify_user_status(
    user_id: UUID,
    status_data: UserStatusUpdate,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    return update_user_status(db, user_id, status_data.is_active, current_admin)
