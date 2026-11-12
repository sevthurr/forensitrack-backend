import logging
import secrets
from uuid import UUID
from typing import Any
from fastapi import HTTPException, status
from sqlalchemy import select, func, or_, desc
from sqlalchemy.orm import Session
from supabase import create_client

from src.core.config import settings
from src.entities.models import Profile
from src.audit.service import record_audit
from src.users.schemas import UserCreate, UserUpdate, UserProfileUpdate

logger = logging.getLogger(__name__)


DEFAULT_TEMP_PASSWORD = "ForensiTrack@2026"


def get_admin_supabase_client():
    if not settings.supabase_service_role_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="SUPABASE_SERVICE_ROLE_KEY is not configured on the server. Administrative user creation requires service role privileges.",
        )
    return create_client(settings.supabase_url, settings.supabase_service_role_key)


def list_users(
    db: Session,
    search: str | None = None,
    role: str | None = None,
    is_active: bool | None = None,
    skip: int = 0,
    limit: int = 50,
) -> tuple[int, list[Profile]]:
    query = select(Profile)

    if search:
        search_filter = f"%{search.strip()}%"
        query = query.where(Profile.full_name.ilike(search_filter))
    if role:
        query = query.where(Profile.role == role.lower())
    if is_active is not None:
        query = query.where(Profile.is_active == is_active)

    total_query = select(func.count()).select_from(query.subquery())
    total = db.scalar(total_query) or 0

    users = db.execute(
        query.order_by(desc(Profile.created_at)).offset(skip).limit(limit)
    ).scalars().all()

    if settings.supabase_service_role_key and users:
        try:
            admin_client = get_admin_supabase_client()
            auth_users = admin_client.auth.admin.list_users()
            email_map = {str(au.id): au.email for au in auth_users if getattr(au, "email", None)}
            for u in users:
                u.email = email_map.get(str(u.id))
        except Exception as err:
            logger.debug(f"Could not fetch auth user emails: {err}")

    return total, list(users)


def get_user_by_id(db: Session, user_id: UUID) -> Profile:
    user = db.get(Profile, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    return user


def count_active_administrators(db: Session) -> int:
    return db.scalar(
        select(func.count(Profile.id)).where(
            Profile.role == "administrator",
            Profile.is_active.is_(True),
        )
    ) or 0


def create_user_account(
    db: Session,
    user_data: UserCreate,
    current_admin: dict,
) -> Profile:
    admin_client = get_admin_supabase_client()
    created_auth_user_id: str | None = None

    try:
        password_to_set = user_data.password or DEFAULT_TEMP_PASSWORD
        auth_response = admin_client.auth.admin.create_user({
            "email": user_data.email,
            "password": password_to_set,
            "email_confirm": True,
            "user_metadata": {
                "full_name": user_data.full_name,
                "role": user_data.role,
            },
        })

        if not auth_response.user or not auth_response.user.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to create user in Supabase Auth",
            )

        created_auth_user_id = str(auth_response.user.id)
        user_uuid = UUID(created_auth_user_id)

        # Check if profile already exists
        existing_profile = db.get(Profile, user_uuid)
        if existing_profile:
            profile = existing_profile
            profile.full_name = user_data.full_name
            profile.role = user_data.role
            profile.is_active = True
        else:
            profile = Profile(
                id=user_uuid,
                full_name=user_data.full_name,
                role=user_data.role,
                is_active=True,
            )
            db.add(profile)

        # Centralized audit logging
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="USER_CREATED",
            entity_type="USER",
            entity_id=user_uuid,
            details={
                "email": user_data.email,
                "role": user_data.role,
                "full_name": user_data.full_name,
            },
        )

        db.commit()
        db.refresh(profile)
        profile.email = user_data.email
        return profile

    except HTTPException:
        db.rollback()
        if created_auth_user_id:
            try:
                admin_client.auth.admin.delete_user(created_auth_user_id)
            except Exception as cleanup_err:
                logger.error(f"Error cleaning up auth user {created_auth_user_id}: {cleanup_err}")
        raise

    except Exception as err:
        db.rollback()
        if created_auth_user_id:
            try:
                admin_client.auth.admin.delete_user(created_auth_user_id)
            except Exception as cleanup_err:
                logger.error(f"Error cleaning up auth user {created_auth_user_id}: {cleanup_err}")

        error_message = str(err)
        if "already registered" in error_message.lower() or "unique" in error_message.lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A user with this email address already exists",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"User creation failed: {error_message}",
        )


def update_user(
    db: Session,
    user_id: UUID,
    update_data: UserUpdate,
    current_admin: dict,
) -> Profile:
    target_user = get_user_by_id(db, user_id)

    # Self-demotion safeguard
    if str(current_admin["id"]) == str(user_id):
        if update_data.role is not None and update_data.role != target_user.role:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot demote their own account role",
            )

    # Demoting last administrator safeguard
    if (
        update_data.role is not None
        and target_user.role == "administrator"
        and update_data.role != "administrator"
    ):
        active_admins = count_active_administrators(db)
        if active_admins <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the last active administrator",
            )

    changed_details = {}

    if update_data.full_name is not None and update_data.full_name != target_user.full_name:
        changed_details["old_full_name"] = target_user.full_name
        changed_details["new_full_name"] = update_data.full_name
        target_user.full_name = update_data.full_name

    if update_data.role is not None and update_data.role != target_user.role:
        changed_details["old_role"] = target_user.role
        changed_details["new_role"] = update_data.role
        target_user.role = update_data.role

    if changed_details:
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="USER_UPDATED",
            entity_type="USER",
            entity_id=user_id,
            details=changed_details,
        )
        db.commit()
        db.refresh(target_user)

    return target_user


def update_user_status(
    db: Session,
    user_id: UUID,
    is_active: bool,
    current_admin: dict,
) -> Profile:
    target_user = get_user_by_id(db, user_id)

    # Self-deactivation safeguard
    if str(current_admin["id"]) == str(user_id) and not is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account",
        )

    # Last active administrator safeguard
    if not is_active and target_user.role == "administrator" and target_user.is_active:
        active_admins = count_active_administrators(db)
        if active_admins <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot deactivate the last active administrator",
            )

    if target_user.is_active != is_active:
        target_user.is_active = is_active
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="USER_STATUS_CHANGED",
            entity_type="USER",
            entity_id=user_id,
            details={"is_active": is_active},
        )
        db.commit()
        db.refresh(target_user)

    return target_user


def update_self_profile(
    db: Session,
    profile_data: UserProfileUpdate,
    current_user: dict,
) -> Profile:
    profile = get_user_by_id(db, current_user["id"])
    details: dict[str, Any] = {}
    if profile.full_name != profile_data.full_name:
        details["old_full_name"] = profile.full_name
        details["new_full_name"] = profile_data.full_name
        profile.full_name = profile_data.full_name

    if profile_data.email and settings.supabase_service_role_key:
        try:
            admin_client = get_admin_supabase_client()
            admin_client.auth.admin.update_user_by_id(
                str(profile.id),
                {"email": profile_data.email, "email_confirm": True},
            )
            details["new_email"] = profile_data.email
            profile.email = profile_data.email
        except Exception as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to update email: {err}",
            )

    if details:
        record_audit(
            db=db,
            actor_id=current_user["id"],
            action="PROFILE_UPDATED",
            entity_type="USER",
            entity_id=profile.id,
            details=details,
        )
        db.commit()
        db.refresh(profile)
        if profile_data.email:
            profile.email = profile_data.email
    return profile
