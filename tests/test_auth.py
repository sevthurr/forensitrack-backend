import time
import uuid
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from unittest.mock import MagicMock, patch
from fastapi import status

from src.auth.dependencies import get_current_user, jwks_client
from src.entities.models import Profile

_TEST_EC_PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
_TEST_EC_PUBLIC_KEY = _TEST_EC_PRIVATE_KEY.public_key()
_OTHER_EC_PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())


def _fake_es256_signing_key():
    fake_key = MagicMock()
    fake_key.key = _TEST_EC_PUBLIC_KEY
    return fake_key


def test_missing_auth_header(client):
    res = client.get("/api/auth/me")
    assert res.status_code == status.HTTP_401_UNAUTHORIZED


def test_invalid_auth_token_format(client):
    res = client.get("/api/auth/me", headers={"Authorization": "Bearer invalid_gibberish_token"})
    assert res.status_code == status.HTTP_401_UNAUTHORIZED


def test_expired_auth_token(client, db_session):
    fake_key = _fake_es256_signing_key()
    user_id = str(uuid.uuid4())
    payload = {
        "sub": user_id,
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "exp": int(time.time()) - 3600,
    }
    expired_token = jwt.encode(payload, _TEST_EC_PRIVATE_KEY, algorithm="ES256")

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
            assert res.status_code == status.HTTP_401_UNAUTHORIZED
            assert "Invalid or expired" in res.json()["detail"]


def test_missing_profile_in_db(client, db_session):
    fake_key = _fake_es256_signing_key()
    user_id = str(uuid.uuid4())

    payload = {
        "sub": user_id,
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    valid_token = jwt.encode(payload, _TEST_EC_PRIVATE_KEY, algorithm="ES256")

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {valid_token}"})
            assert res.status_code == status.HTTP_403_FORBIDDEN
            assert "profile does not exist" in res.json()["detail"]


def test_inactive_user_token(client, db_session, inactive_user):
    fake_key = _fake_es256_signing_key()

    payload = {
        "sub": str(inactive_user["id"]),
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    valid_token = jwt.encode(payload, _TEST_EC_PRIVATE_KEY, algorithm="ES256")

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


def test_aal1_jwt_rejected_and_aal2_allowed_on_protected_endpoints(client, db_session, investigator_1):
    fake_key = _fake_es256_signing_key()
    now_ts = int(time.time())

    aal1_token = jwt.encode(
        {
            "sub": str(investigator_1["id"]),
            "iss": "https://example.supabase.co/auth/v1",
            "aud": "authenticated",
            "aal": "aal1",
            "amr": [{"method": "password", "timestamp": now_ts}],
            "iat": now_ts,
            "exp": now_ts + 3600,
        },
        _TEST_EC_PRIVATE_KEY,
        algorithm="ES256",
    )

    aal2_token = jwt.encode(
        {
            "sub": str(investigator_1["id"]),
            "iss": "https://example.supabase.co/auth/v1",
            "aud": "authenticated",
            "aal": "aal2",
            "amr": [{"method": "password", "timestamp": now_ts}, {"method": "totp", "timestamp": now_ts}],
            "iat": now_ts,
            "exp": now_ts + 3600,
        },
        _TEST_EC_PRIVATE_KEY,
        algorithm="ES256",
    )

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            # AAL1 can read /api/auth/me to determine MFA routing
            me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {aal1_token}"})
            assert me_res.status_code == status.HTTP_200_OK
            assert me_res.json()["aal"] == "aal1"

            # AAL1 is rejected from protected endpoints
            assert client.get("/api/cases", headers={"Authorization": f"Bearer {aal1_token}"}).status_code == status.HTTP_403_FORBIDDEN
            assert client.get("/api/dashboard/stats", headers={"Authorization": f"Bearer {aal1_token}"}).status_code == status.HTTP_403_FORBIDDEN
            assert client.get("/api/users/profile/me", headers={"Authorization": f"Bearer {aal1_token}"}).status_code == status.HTTP_403_FORBIDDEN

            # AAL2 is allowed on protected endpoints
            assert client.get("/api/cases", headers={"Authorization": f"Bearer {aal2_token}"}).status_code == status.HTTP_200_OK


def test_mfa_reset_invalidates_prior_aal2_jwt(client, db_session, investigator_1):
    from datetime import datetime, timezone

    fake_key = _fake_es256_signing_key()
    now_ts = int(time.time())
    pre_reset_ts = now_ts - 60
    post_reset_ts = now_ts + 5

    prior_aal2_token = jwt.encode(
        {
            "sub": str(investigator_1["id"]),
            "iss": "https://example.supabase.co/auth/v1",
            "aud": "authenticated",
            "aal": "aal2",
            "amr": [{"method": "password", "timestamp": pre_reset_ts}, {"method": "totp", "timestamp": pre_reset_ts}],
            "iat": pre_reset_ts,
            "exp": now_ts + 3600,
        },
        _TEST_EC_PRIVATE_KEY,
        algorithm="ES256",
    )

    # A refreshed token has a NEW iat (> tokens_revoked_before), but pre-reset amr timestamps
    refreshed_token = jwt.encode(
        {
            "sub": str(investigator_1["id"]),
            "iss": "https://example.supabase.co/auth/v1",
            "aud": "authenticated",
            "aal": "aal2",
            "amr": [{"method": "password", "timestamp": pre_reset_ts}, {"method": "totp", "timestamp": pre_reset_ts}],
            "iat": post_reset_ts,
            "exp": now_ts + 3600,
        },
        _TEST_EC_PRIVATE_KEY,
        algorithm="ES256",
    )

    # A legitimate new session has BOTH iat and amr timestamps >= tokens_revoked_before
    new_session_token = jwt.encode(
        {
            "sub": str(investigator_1["id"]),
            "iss": "https://example.supabase.co/auth/v1",
            "aud": "authenticated",
            "aal": "aal2",
            "amr": [{"method": "password", "timestamp": post_reset_ts}, {"method": "totp", "timestamp": post_reset_ts + 2}],
            "iat": post_reset_ts + 2,
            "exp": now_ts + 3600,
        },
        _TEST_EC_PRIVATE_KEY,
        algorithm="ES256",
    )

    # Simulate MFA reset occurring at now_ts
    db_user = db_session.get(Profile, investigator_1["id"])
    db_user.tokens_revoked_before = datetime.fromtimestamp(now_ts, tz=timezone.utc).replace(tzinfo=None)
    db_session.commit()

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            res_old = client.get("/api/cases", headers={"Authorization": f"Bearer {prior_aal2_token}"})
            assert res_old.status_code == status.HTTP_401_UNAUTHORIZED
            assert "invalidated" in res_old.json()["detail"].lower()

            res_refreshed = client.get("/api/cases", headers={"Authorization": f"Bearer {refreshed_token}"})
            assert res_refreshed.status_code == status.HTTP_401_UNAUTHORIZED
            assert "invalidated" in res_refreshed.json()["detail"].lower()

            res_new = client.get("/api/cases", headers={"Authorization": f"Bearer {new_session_token}"})
            assert res_new.status_code == status.HTTP_200_OK


def test_wrong_signature_and_unsupported_hs256_algorithm_rejected(client, db_session, investigator_1):
    fake_key = _fake_es256_signing_key()
    now_ts = int(time.time())
    base_claims = {
        "sub": str(investigator_1["id"]),
        "iss": "https://example.supabase.co/auth/v1",
        "aud": "authenticated",
        "aal": "aal2",
        "iat": now_ts,
        "exp": now_ts + 3600,
    }

    wrong_sig_token = jwt.encode(base_claims, _OTHER_EC_PRIVATE_KEY, algorithm="ES256")
    hs256_token = jwt.encode(base_claims, "symmetric_secret_should_not_work_32b", algorithm="HS256")

    with patch("src.core.config.settings.supabase_url", "https://example.supabase.co"):
        with patch.object(jwks_client, "get_signing_key_from_jwt", return_value=fake_key):
            res_bad_sig = client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_sig_token}"})
            assert res_bad_sig.status_code == status.HTTP_401_UNAUTHORIZED

            res_hs256 = client.get("/api/auth/me", headers={"Authorization": f"Bearer {hs256_token}"})
            assert res_hs256.status_code == status.HTTP_401_UNAUTHORIZED


def test_production_config_validation_rejects_wildcard_or_empty_cors():
    import pytest
    from src.core.config import Settings

    base_kwargs = {
        "database_url": "postgresql+psycopg://forensitrack_app:pw@localhost:5432/postgres",
        "supabase_url": "https://example.supabase.co",
        "supabase_publishable_key": "anon",
    }

    # Wildcard rejected in any environment
    with pytest.raises(ValueError, match="wildcard"):
        Settings(**base_kwargs, app_env="development", cors_origins="*").validate_production_settings()

    # Empty CORS_ORIGINS rejected in production
    with pytest.raises(ValueError, match="explicit frontend origin"):
        Settings(**base_kwargs, app_env="production", cors_origins="").validate_production_settings()

    # Explicit origin passes in production
    Settings(
        **base_kwargs,
        app_env="production",
        cors_origins="https://forensitrack.vercel.app",
    ).validate_production_settings()
