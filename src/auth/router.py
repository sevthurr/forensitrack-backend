import re
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from src.auth.dependencies import (
    get_authenticated_profile,
    require_administrator,
    require_investigator,
)
from src.audit.service import record_audit
from src.database.core import get_db
from src.entities.models import AuditLog, Profile, utc_now
from src.rate_limiting import limiter
from src.users.service import get_admin_supabase_client

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class AuthAuditEvent(BaseModel):
    event: Literal["USER_LOGOUT", "PASSWORD_CHANGED"]


class CompleteMfaPayload(BaseModel):
    action: Literal["enroll", "verify"]


class SetupPasswordPayload(BaseModel):
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)


def _validate_password_strength(password: str, confirm_password: str) -> None:
    if password != confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passwords do not match.",
        )
    if (
        len(password) < 8
        or not re.search(r"[A-Z]", password)
        or not re.search(r"[a-z]", password)
        or not re.search(r"\d", password)
        or not re.search(r"[^A-Za-z0-9]", password)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters and include uppercase, lowercase, a number, and a special character.",
        )


def _serialize_profile(profile: Profile) -> dict:
    return {
        "id": profile.id,
        "full_name": profile.full_name,
        "role": profile.role,
        "is_active": profile.is_active,
        "onboarding_status": profile.onboarding_status,
        "invited_at": profile.invited_at,
        "password_set_at": profile.password_set_at,
        "onboarding_completed_at": profile.onboarding_completed_at,
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
    }


@router.get("/me")
def get_my_profile(
    current_user: Annotated[dict, Depends(get_authenticated_profile)]
):
    return current_user


@router.post("/setup-password")
def setup_invited_password(
    payload: SetupPasswordPayload,
    current_user: Annotated[dict, Depends(get_authenticated_profile)],
    db: Session = Depends(get_db),
):
    """
    Backend-controlled password setup for invited users.
    Updates the user's password in Supabase Auth via the Admin API and transitions
    onboarding_status from 'invited' -> 'password_set' (still Pending Invite until
    first password-based login).
    """
    _validate_password_strength(payload.password, payload.confirm_password)

    profile = db.get(Profile, current_user["id"])
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account profile does not exist",
        )

    if profile.onboarding_status == "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Account is already active.",
        )

    try:
        admin_client = get_admin_supabase_client()
        admin_client.auth.admin.update_user_by_id(
            str(profile.id),
            {"password": payload.password},
        )
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to update account password: {str(err)}",
        )

    profile.onboarding_status = "password_set"
    profile.password_set_at = utc_now()
    record_audit(
        db=db,
        actor_id=profile.id,
        action="ACCOUNT_SETUP_COMPLETED",
        entity_type="AUTH",
        entity_id=profile.id,
        details={"role": profile.role},
    )
    db.commit()
    db.refresh(profile)

    return _serialize_profile(profile)


@router.post("/activate")
def activate_account_on_first_login(
    current_user: Annotated[dict, Depends(get_authenticated_profile)],
    db: Session = Depends(get_db),
):
    """
    Transitions a 'password_set' account to 'completed' (Active) ONLY when
    authenticated via a password-based + TOTP MFA-verified Supabase session
    (aal == 'aal2' and amr includes both 'password' and 'totp').
    """
    profile = db.get(Profile, current_user["id"])
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account profile does not exist",
        )

    if not profile.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated or inactive",
        )

    if profile.onboarding_status == "invited":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password setup must be completed before account activation.",
        )

    if profile.onboarding_status == "password_set":
        auth_methods = current_user.get("auth_methods") or []
        if "password" not in auth_methods:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password-based authentication is required to activate your account. Invitation sessions cannot activate accounts.",
            )
        if current_user.get("aal") != "aal2" or "totp" not in auth_methods:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Google Authenticator MFA verification (AAL2) is required before activating your account.",
            )

        profile.onboarding_status = "completed"
        profile.onboarding_completed_at = utc_now()
        record_audit(
            db=db,
            actor_id=profile.id,
            action="ACCOUNT_ACTIVATED",
            entity_type="AUTH",
            entity_id=profile.id,
            details={"role": profile.role},
        )
        db.commit()
        db.refresh(profile)

    res = _serialize_profile(profile)
    res["aal"] = current_user.get("aal")
    return res


@router.post("/mfa/complete")
def complete_mfa_login(
    payload: CompleteMfaPayload,
    current_user: Annotated[dict, Depends(get_authenticated_profile)],
    db: Session = Depends(get_db),
):
    """
    Server-side verification of completed MFA enrollment/challenge.
    Requires a verified AAL2 JWT with TOTP in amr, activates pending 'password_set'
    accounts once, and records MFA_ENROLLED, MFA_VERIFIED, and USER_LOGIN audit logs.
    """
    profile = db.get(Profile, current_user["id"])
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account profile does not exist",
        )

    if not profile.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated or inactive",
        )

    if profile.onboarding_status == "invited":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password setup must be completed before MFA verification.",
        )

    auth_methods = current_user.get("auth_methods") or []
    if current_user.get("aal") != "aal2" or "totp" not in auth_methods:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified TOTP MFA session (AAL2) is required.",
        )

    if profile.onboarding_status == "password_set":
        if "password" not in auth_methods:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password-based authentication is required to activate your account.",
            )
        profile.onboarding_status = "completed"
        profile.onboarding_completed_at = utc_now()
        record_audit(
            db=db,
            actor_id=profile.id,
            action="ACCOUNT_ACTIVATED",
            entity_type="AUTH",
            entity_id=profile.id,
            details={"role": profile.role},
        )

    session_id = current_user.get("session_id")
    if session_id:
        existing_session_logs = (
            db.query(AuditLog)
            .filter(
                AuditLog.action == "MFA_VERIFIED",
                AuditLog.entity_id == profile.id,
            )
            .all()
        )
        if any((row.details or {}).get("session_id") == session_id for row in existing_session_logs):
            res = _serialize_profile(profile)
            res["aal"] = "aal2"
            return res

    if payload.action == "enroll":
        enroll_query = db.query(AuditLog).filter(
            AuditLog.action == "MFA_ENROLLED",
            AuditLog.entity_id == profile.id,
        )
        if profile.tokens_revoked_before is not None:
            enroll_query = enroll_query.filter(AuditLog.created_at >= profile.tokens_revoked_before)
        if enroll_query.first() is None:
            record_audit(
                db=db,
                actor_id=profile.id,
                action="MFA_ENROLLED",
                entity_type="AUTH",
                entity_id=profile.id,
                details={"role": profile.role, "factor_type": "totp"},
            )

    verified_details = {"role": profile.role, "aal": "aal2"}
    if session_id:
        verified_details["session_id"] = session_id

    record_audit(
        db=db,
        actor_id=profile.id,
        action="MFA_VERIFIED",
        entity_type="AUTH",
        entity_id=profile.id,
        details=verified_details,
    )
    record_audit(
        db=db,
        actor_id=profile.id,
        action="USER_LOGIN",
        entity_type="AUTH",
        entity_id=profile.id,
        details=verified_details,
    )

    db.commit()
    db.refresh(profile)

    res = _serialize_profile(profile)
    res["aal"] = "aal2"
    return res


@router.post("/complete-onboarding")
def complete_onboarding(
    current_user: Annotated[dict, Depends(get_authenticated_profile)],
    db: Session = Depends(get_db),
):
    """
    Explicitly rejects direct onboarding completion attempts without verified
    password setup and password-based login.
    """
    profile = db.get(Profile, current_user["id"])
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account profile does not exist",
        )

    if profile.onboarding_status == "invited":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password setup cannot be bypassed. Complete password setup via /api/auth/setup-password.",
        )

    if profile.onboarding_status == "password_set":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account activation requires signing in with your password.",
        )

    return _serialize_profile(profile)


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
@limiter.limit("10/minute")
def log_auth_event(
    request: Request,
    payload: AuthAuditEvent,
    current_user: Annotated[dict, Depends(get_authenticated_profile)],
    db: Session = Depends(get_db),
):
    record_audit(
        db=db,
        actor_id=current_user["id"],
        action=payload.event,
        entity_type="AUTH",
        entity_id=current_user["id"],
        details={
            "role": current_user.get("role"),
            "source": "client_reported",
        },
    )
    db.commit()
