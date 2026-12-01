import logging
import secrets
from uuid import UUID
from typing import Any
import httpx
from fastapi import HTTPException, status
from sqlalchemy import select, func, or_, desc
from sqlalchemy.orm import Session
from supabase import ClientOptions, create_client

from src.core.config import settings
from src.entities.models import Profile, utc_now
from src.audit.service import record_audit
from src.users.schemas import UserCreate, UserUpdate, UserProfileUpdate

logger = logging.getLogger(__name__)


# Supabase Auth's invite/reset calls synchronously wait for SMTP delivery, which
# frequently exceeds httpx's 5s default read timeout in deployed environments.
SUPABASE_ADMIN_HTTP_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


def get_admin_supabase_client():
    if not settings.supabase_service_role_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="SUPABASE_SERVICE_ROLE_KEY is not configured on the server. Administrative user creation requires service role privileges.",
        )
    return create_client(
        settings.supabase_url,
        settings.supabase_service_role_key,
        options=ClientOptions(
            flow_type="implicit",
            auto_refresh_token=False,
            persist_session=False,
            httpx_client=httpx.Client(
                timeout=SUPABASE_ADMIN_HTTP_TIMEOUT,
                follow_redirects=True,
                http2=True,
            ),
        ),
    )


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
    normalized_email = user_data.email.strip().lower()

    try:
        # Check for existing account with same email before inviting
        try:
            existing_auth_users = admin_client.auth.admin.list_users()
            for au in existing_auth_users:
                if (getattr(au, "email", None) or "").strip().lower() == normalized_email:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="A user with this email address already exists",
                    )
        except HTTPException:
            raise
        except Exception as list_err:
            logger.debug(f"Pre-invite email check skipped: {list_err}")

        redirect_to = settings.get_invite_redirect_url()
        logger.info("Sending Supabase invite to %s with redirect_to=%s", normalized_email, redirect_to)
        auth_response = admin_client.auth.admin.invite_user_by_email(
            normalized_email,
            {
                "redirect_to": redirect_to,
                "data": {
                    "full_name": user_data.full_name,
                    "role": user_data.role,
                },
            },
        )

        if not auth_response.user or not auth_response.user.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to send invitation via Supabase Auth",
            )

        created_auth_user_id = str(auth_response.user.id)
        user_uuid = UUID(created_auth_user_id)
        now = utc_now()

        # Check if profile already exists
        existing_profile = db.get(Profile, user_uuid)
        if existing_profile:
            created_auth_user_id = None  # Never delete an already-existing user's Auth record
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A user with this email address already exists",
            )

        profile = Profile(
            id=user_uuid,
            full_name=user_data.full_name,
            role=user_data.role,
            is_active=True,
            onboarding_status="invited",
            invited_at=now,
        )
        db.add(profile)

        # Centralized audit logging (no tokens, passwords, or secrets)
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="USER_INVITED",
            entity_type="USER",
            entity_id=user_uuid,
            details={
                "email": normalized_email,
                "role": user_data.role,
                "full_name": user_data.full_name,
            },
        )

        db.commit()
        db.refresh(profile)
        profile.email = normalized_email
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
        if "already registered" in error_message.lower() or "already exists" in error_message.lower() or "unique" in error_message.lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A user with this email address already exists",
            )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Invitation delivery failed: {error_message}",
        )


def resend_user_invitation(
    db: Session,
    user_id: UUID,
    current_admin: dict,
) -> Profile:
    target_user = get_user_by_id(db, user_id)

    if not target_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot resend invitation to a deactivated account",
        )

    if target_user.onboarding_status == "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User has already completed account setup",
        )

    admin_client = get_admin_supabase_client()
    try:
        auth_user_resp = admin_client.auth.admin.get_user_by_id(str(user_id))
        email = getattr(getattr(auth_user_resp, "user", None), "email", None)
        if not email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No email address found for this user in Supabase Auth",
            )

        redirect_to = settings.get_invite_redirect_url()
        logger.info("Resending Supabase invite to %s with redirect_to=%s", email, redirect_to)
        try:
            admin_client.auth.admin.invite_user_by_email(
                email,
                {
                    "redirect_to": redirect_to,
                    "data": {
                        "full_name": target_user.full_name,
                        "role": target_user.role,
                    },
                },
            )
        except Exception as invite_err:
            err_lower = str(invite_err).lower()
            if (
                "already been registered" in err_lower
                or "already registered" in err_lower
                or "already exists" in err_lower
            ):
                # User already clicked the initial invite link (confirming email in auth.users)
                # but exited before completing password setup/activation; send a fresh single-use link.
                logger.info(
                    "User %s already confirmed in Supabase Auth; sending recovery link with redirect_to=%s",
                    email,
                    redirect_to,
                )
                admin_client.auth.reset_password_for_email(
                    email,
                    {"redirect_to": redirect_to},
                )
            else:
                raise
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to resend invitation: {str(err)}",
        )

    target_user.invited_at = utc_now()
    record_audit(
        db=db,
        actor_id=current_admin["id"],
        action="INVITATION_RESENT",
        entity_type="USER",
        entity_id=user_id,
        details={
            "email": email,
            "role": target_user.role,
        },
    )
    db.commit()
    db.refresh(target_user)
    target_user.email = email
    return target_user


def reset_user_mfa(
    db: Session,
    user_id: UUID,
    current_admin: dict,
) -> Profile:
    """
    Administrator-assisted MFA recovery.
    Deletes all enrolled MFA factors for the target user via Supabase Admin API,
    revokes previously issued tokens via tokens_revoked_before, preserves the
    user's profile/role/data, and logs MFA_RESET.
    """
    if str(current_admin["id"]) == str(user_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot reset their own MFA factor. Use the Supabase project-owner recovery procedure if locked out.",
        )

    target_user = get_user_by_id(db, user_id)
    admin_client = get_admin_supabase_client()
    removed_count = 0

    try:
        factors_resp = admin_client.auth.admin.mfa.list_factors({"user_id": str(user_id)})
        factors = factors_resp if isinstance(factors_resp, list) else getattr(factors_resp, "factors", []) or []
        for factor in factors:
            factor_id = getattr(factor, "id", None) or (factor.get("id") if isinstance(factor, dict) else None)
            if factor_id:
                admin_client.auth.admin.mfa.delete_factor({"user_id": str(user_id), "id": str(factor_id)})
                removed_count += 1
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to reset user MFA factors: {str(err)}",
        )

    target_user.tokens_revoked_before = utc_now().replace(microsecond=0)
    record_audit(
        db=db,
        actor_id=current_admin["id"],
        action="MFA_RESET",
        entity_type="USER",
        entity_id=user_id,
        details={
            "role": target_user.role,
            "factors_removed": removed_count,
        },
    )
    db.commit()
    db.refresh(target_user)
    return target_user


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
