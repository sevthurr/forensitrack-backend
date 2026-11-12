import time
import uuid
import jwt
from unittest.mock import MagicMock, patch
from fastapi import status

from src.auth.dependencies import get_current_user, jwks_client
from src.entities.models import Profile


def test_missing_auth_header(client):
    res = client.get("/api/auth/me")
    assert res.status_code == status.HTTP_401_UNAUTHORIZED


def test_invalid_auth_token_format(client):
    res = client.get("/api/auth/me", headers={"Authorization": "Bearer invalid_gibberish_token"})
    assert res.status_code == status.HTTP_401_UNAUTHORIZED


def test_expired_auth_token(client, db_session):
    # Mocking signing key
    fake_key = MagicMock()
    fake_key.key = "secret_test_key"

    user_id = str(uuid.uuid4())
    # Create expired token
    payload = {
        "sub": user_id,
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "exp": int(time.time()) - 3600,
    }
    expired_token = jwt.encode(payload, "secret_test_key", algorithm="HS256")

    with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
        res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
        assert res.status_code == status.HTTP_401_UNAUTHORIZED
        assert "Invalid or expired" in res.json()["detail"]


def test_missing_profile_in_db(client, db_session):
    fake_key = MagicMock()
    fake_key.key = "secret_test_key"
    user_id = str(uuid.uuid4())

    payload = {
        "sub": user_id,
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    valid_token = jwt.encode(payload, "secret_test_key", algorithm="HS256")

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {valid_token}"})
            assert res.status_code == status.HTTP_403_FORBIDDEN
            assert "profile does not exist" in res.json()["detail"]


def test_inactive_user_token(client, db_session, inactive_user):
    fake_key = MagicMock()
    fake_key.key = "secret_test_key"

    payload = {
        "sub": str(inactive_user["id"]),
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    valid_token = jwt.encode(payload, "secret_test_key", algorithm="HS256")

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {valid_token}"})
            assert res.status_code == status.HTTP_403_FORBIDDEN
            assert "deactivated" in res.json()["detail"].lower()


def test_admin_role_access(admin_client):
    res_admin = admin_client.get("/api/auth/admin-check")
    assert res_admin.status_code == status.HTTP_200_OK
    assert res_admin.json()["role"] == "administrator"

    res_inv = admin_client.get("/api/auth/investigator-check")
    assert res_inv.status_code == status.HTTP_403_FORBIDDEN


def test_investigator_role_access(investigator_client):
    res_inv = investigator_client.get("/api/auth/investigator-check")
    assert res_inv.status_code == status.HTTP_200_OK
    assert res_inv.json()["role"] == "investigator"

    res_admin = investigator_client.get("/api/auth/admin-check")
    assert res_admin.status_code == status.HTTP_403_FORBIDDEN
