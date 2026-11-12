from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from src.core.config import settings
from src.database.core import get_db
from src.entities.models import Profile

bearer_scheme = HTTPBearer(auto_error=True)

# Supabase JWKS client for live verification
jwks_url = f"{settings.supabase_url.rstrip('/')}/auth/v1/.well-known/jwks.json"
jwks_client = PyJWKClient(jwks_url)


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    token = credentials.credentials

    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256", "ES256", "HS256"],
            audience="authenticated",
            issuer=f"{settings.supabase_url.rstrip('/')}/auth/v1",
            leeway=60,
            options={"require": ["exp", "sub", "iss", "aud"]},
        )
        user_id = payload["sub"]

    except (jwt.PyJWTError, ValueError) as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_uuid = UUID(str(user_id))
    profile = db.get(Profile, user_uuid)

    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account profile does not exist",
        )

    if not profile.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated or inactive",
        )

    return {
        "id": profile.id,
        "full_name": profile.full_name,
        "role": profile.role,
        "is_active": profile.is_active,
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
    }


def require_administrator(
    current_user: Annotated[dict, Depends(get_current_user)],
) -> dict:
    if current_user.get("role") != "administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required",
        )
    return current_user


def require_investigator(
    current_user: Annotated[dict, Depends(get_current_user)],
) -> dict:
    if current_user.get("role") != "investigator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Investigator access required",
        )
    return current_user


def check_case_access(case_id: UUID, current_user: dict, db: Session) -> dict:
    """
    Verifies that the current user has authorization to access the specified case.
    - Administrators can access any existing case.
    - Investigators can access only cases assigned to them.
    If unauthorized or non-existent, raises 404 to avoid leaking case existence.
    """
    case = db.execute(
        text("SELECT id, case_number, title, description, status, created_by, created_at, updated_at FROM cases WHERE id = :case_id"),
        {"case_id": case_id},
    ).mappings().first()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )

    if current_user.get("role") == "administrator":
        return dict(case)

    # Investigator: check assignment
    assignment = db.execute(
        text("SELECT 1 FROM case_assignments WHERE case_id = :case_id AND investigator_id = :user_id"),
        {"case_id": case_id, "user_id": current_user["id"]},
    ).first()

    if not assignment:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found",
        )

    return dict(case)
