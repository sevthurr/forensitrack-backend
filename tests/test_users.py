import uuid
from unittest.mock import MagicMock, patch
from fastapi import status
from src.auth.dependencies import get_authenticated_profile, get_current_user
from src.entities.models import AuditLog, Profile
from src.main import app


def test_list_users(admin_client, investigator_1):
    res = admin_client.get("/api/users")
    assert res.status_code == status.HTTP_200_OK
    data = res.json()
    assert data["total"] >= 1
    assert any(u["id"] == str(investigator_1["id"]) for u in data["items"])


def test_investigator_cannot_list_or_manage_users(investigator_client, investigator_1):
    res_list = investigator_client.get("/api/users")
    assert res_list.status_code == status.HTTP_403_FORBIDDEN

    res_post = investigator_client.post(
        "/api/users",
        json={"email": "new@forensitrack.local", "full_name": "Test", "role": "investigator"},
    )
    assert res_post.status_code == status.HTTP_403_FORBIDDEN


def test_create_user_admin_flow(admin_client, db_session):
    mock_supabase = MagicMock()
    fake_user_id = uuid.uuid4()
    mock_supabase.auth.admin.list_users.return_value = []
    mock_supabase.auth.admin.invite_user_by_email.return_value = MagicMock(
        user=MagicMock(id=str(fake_user_id))
    )

    with patch("src.users.service.get_admin_supabase_client", return_value=mock_supabase):
        res = admin_client.post(
            "/api/users",
            json={
                "email": "investigator.new@forensitrack.com",
                "full_name": "New Forensic Agent",
                "role": "investigator",
            },
        )
        assert res.status_code == status.HTTP_201_CREATED
        data = res.json()
        assert data["full_name"] == "New Forensic Agent"
        assert data["role"] == "investigator"
        assert data["is_active"] is True
        assert data["onboarding_status"] == "invited"

        mock_supabase.auth.admin.invite_user_by_email.assert_called_once()
        audit_row = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == "USER_INVITED", AuditLog.entity_id == fake_user_id)
            .first()
        )
        assert audit_row is not None
        assert "password" not in audit_row.details
        assert "token" not in audit_row.details


def test_invite_duplicate_email_returns_409(admin_client, db_session):
    mock_supabase = MagicMock()
    mock_supabase.auth.admin.list_users.return_value = [
        MagicMock(id=str(uuid.uuid4()), email="existing@forensitrack.com")
    ]

    with patch("src.users.service.get_admin_supabase_client", return_value=mock_supabase):
        res = admin_client.post(
            "/api/users",
            json={
                "email": "existing@forensitrack.com",
                "full_name": "Duplicate User",
                "role": "investigator",
            },
        )
        assert res.status_code == status.HTTP_409_CONFLICT
        mock_supabase.auth.admin.invite_user_by_email.assert_not_called()


def test_invite_delivery_failure_leaves_no_profile(admin_client, db_session):
    mock_supabase = MagicMock()
    mock_supabase.auth.admin.list_users.return_value = []
    mock_supabase.auth.admin.invite_user_by_email.side_effect = RuntimeError("SMTP connection refused")

    with patch("src.users.service.get_admin_supabase_client", return_value=mock_supabase):
        res = admin_client.post(
            "/api/users",
            json={
                "email": "failed.smtp@forensitrack.com",
                "full_name": "Failed Invite",
                "role": "investigator",
            },
        )
        assert res.status_code == status.HTTP_502_BAD_GATEWAY
    assert db_session.query(Profile).filter(Profile.full_name == "Failed Invite").first() is None


def test_investigator_cannot_resend_invitation(investigator_client, db_session):
    invited_id = uuid.uuid4()
    db_session.add(
        Profile(
            id=invited_id,
            full_name="Pending Agent",
            role="investigator",
            is_active=True,
            onboarding_status="invited",
        )
    )
    db_session.commit()

    inv_res = investigator_client.post(f"/api/users/{invited_id}/resend-invite")
    assert inv_res.status_code == status.HTTP_403_FORBIDDEN


def test_resend_invitation_admin_flow(admin_client, db_session):
    invited_id = uuid.uuid4()
    completed_id = uuid.uuid4()
    db_session.add(
        Profile(
            id=invited_id,
            full_name="Pending Agent",
            role="investigator",
            is_active=True,
            onboarding_status="invited",
        )
    )
    db_session.add(
        Profile(
            id=completed_id,
            full_name="Active Agent",
            role="investigator",
            is_active=True,
            onboarding_status="completed",
        )
    )
    db_session.commit()

    mock_supabase = MagicMock()
    mock_supabase.auth.admin.get_user_by_id.return_value = MagicMock(
        user=MagicMock(email="pending.agent@forensitrack.com")
    )

    with patch("src.users.service.get_admin_supabase_client", return_value=mock_supabase):
        res_ok = admin_client.post(f"/api/users/{invited_id}/resend-invite")
        assert res_ok.status_code == status.HTTP_200_OK
        assert res_ok.json()["onboarding_status"] == "invited"

        audit_row = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == "INVITATION_RESENT", AuditLog.entity_id == invited_id)
            .first()
        )
        assert audit_row is not None
        assert "token" not in audit_row.details

        # Cannot resend to user who already completed setup
        res_done = admin_client.post(f"/api/users/{completed_id}/resend-invite")
        assert res_done.status_code == status.HTTP_400_BAD_REQUEST

        # Can resend to user who clicked link (already registered in Auth) or is in password_set (still Pending Invite)
        pw_set_id = uuid.uuid4()
        db_session.add(
            Profile(
                id=pw_set_id,
                full_name="Password Set Agent",
                role="investigator",
                is_active=True,
                onboarding_status="password_set",
            )
        )
        db_session.commit()
        mock_supabase.auth.admin.invite_user_by_email.side_effect = RuntimeError(
            "A user with this email address has already been registered"
        )
        res_pw_set = admin_client.post(f"/api/users/{pw_set_id}/resend-invite")
        assert res_pw_set.status_code == status.HTTP_200_OK
        mock_supabase.auth.reset_password_for_email.assert_called_once()


def test_invited_user_lifecycle_and_bypass_prevention(db_session):
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from src.database.core import get_db

    invited_id = uuid.uuid4()
    profile = Profile(
        id=invited_id,
        full_name="Invited Investigator",
        role="investigator",
        is_active=True,
        onboarding_status="invited",
    )
    db_session.add(profile)
    db_session.commit()

    session_state = {"auth_methods": ["otp"], "aal": "aal1", "session_id": "sess-1"}

    def override_get_db():
        yield db_session

    def override_auth_profile():
        db_session.refresh(profile)
        if not profile.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is deactivated or inactive")
        return {
            "id": profile.id,
            "full_name": profile.full_name,
            "role": profile.role,
            "is_active": profile.is_active,
            "onboarding_status": profile.onboarding_status,
            "invited_at": profile.invited_at,
            "password_set_at": profile.password_set_at,
            "onboarding_completed_at": profile.onboarding_completed_at,
            "tokens_revoked_before": profile.tokens_revoked_before,
            "aal": session_state["aal"],
            "session_id": session_state["session_id"],
            "auth_methods": list(session_state["auth_methods"]),
            "created_at": profile.created_at,
            "updated_at": profile.updated_at,
        }

    prev_db = app.dependency_overrides.get(get_db)
    prev_auth = app.dependency_overrides.get(get_authenticated_profile)
    prev_cur = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_authenticated_profile] = override_auth_profile
    app.dependency_overrides.pop(get_current_user, None)

    try:
        client = TestClient(app)
        # 1. /api/auth/me works for invited user
        me_res = client.get("/api/auth/me")
        assert me_res.status_code == status.HTTP_200_OK
        assert me_res.json()["onboarding_status"] == "invited"

        # 2. Protected endpoints are blocked with 403
        assert client.get("/api/cases").status_code == status.HTTP_403_FORBIDDEN
        assert client.get("/api/evidence").status_code == status.HTTP_403_FORBIDDEN
        assert client.get("/api/dashboard/stats").status_code == status.HTTP_403_FORBIDDEN

        # 3. Direct bypass attempts on /api/auth/complete-onboarding and /api/auth/activate are blocked
        assert client.post("/api/auth/complete-onboarding").status_code == status.HTTP_403_FORBIDDEN
        assert client.post("/api/auth/activate").status_code == status.HTTP_403_FORBIDDEN
        db_session.refresh(profile)
        assert profile.onboarding_status == "invited"

        # 4. Backend-controlled password setup updates Supabase password and sets 'password_set' (NOT 'completed')
        mock_supabase = MagicMock()
        with patch("src.auth.router.get_admin_supabase_client", return_value=mock_supabase):
            setup_res = client.post(
                "/api/auth/setup-password",
                json={"password": "StrongPassword!2026", "confirm_password": "StrongPassword!2026"},
            )
            assert setup_res.status_code == status.HTTP_200_OK
            assert setup_res.json()["onboarding_status"] == "password_set"
            assert setup_res.json()["role"] == "investigator"
            mock_supabase.auth.admin.update_user_by_id.assert_called_once_with(
                str(invited_id), {"password": "StrongPassword!2026"}
            )

        setup_audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == "ACCOUNT_SETUP_COMPLETED", AuditLog.entity_id == invited_id)
            .first()
        )
        assert setup_audit is not None

        # 5. Protected endpoints remain blocked while 'password_set'
        assert client.get("/api/cases").status_code == status.HTTP_403_FORBIDDEN

        # 6. Invitation session (amr=['otp'], aal='aal1') CANNOT activate the account
        act_otp_res = client.post("/api/auth/activate")
        assert act_otp_res.status_code == status.HTTP_403_FORBIDDEN
        db_session.refresh(profile)
        assert profile.onboarding_status == "password_set"

        # 7. Password-only session (amr=['password'], aal='aal1') CANNOT activate or complete MFA
        session_state["auth_methods"] = ["password"]
        session_state["aal"] = "aal1"
        assert client.post("/api/auth/activate").status_code == status.HTTP_403_FORBIDDEN
        assert client.post("/api/auth/mfa/complete", json={"action": "enroll"}).status_code == status.HTTP_403_FORBIDDEN
        assert client.get("/api/cases").status_code == status.HTTP_403_FORBIDDEN
        db_session.refresh(profile)
        assert profile.onboarding_status == "password_set"

        # 8. Deactivated user cannot reactivate themselves even with AAL2
        profile.is_active = False
        db_session.commit()
        session_state["auth_methods"] = ["password", "totp"]
        session_state["aal"] = "aal2"
        assert client.post("/api/auth/mfa/complete", json={"action": "enroll"}).status_code == status.HTTP_403_FORBIDDEN
        db_session.refresh(profile)
        assert profile.onboarding_status == "password_set"

        # 9. Restore active flag and complete password + TOTP MFA (AAL2) -> transitions to 'completed'
        profile.is_active = True
        db_session.commit()
        mfa_res = client.post("/api/auth/mfa/complete", json={"action": "enroll"})
        assert mfa_res.status_code == status.HTTP_200_OK
        assert mfa_res.json()["onboarding_status"] == "completed"
        assert mfa_res.json()["aal"] == "aal2"

        # 10. Repeated call with SAME session_id is idempotent (no duplicate MFA_ENROLLED, MFA_VERIFIED, USER_LOGIN, or ACCOUNT_ACTIVATED)
        mfa_res_same = client.post("/api/auth/mfa/complete", json={"action": "enroll"})
        assert mfa_res_same.status_code == status.HTTP_200_OK
        assert db_session.query(AuditLog).filter(AuditLog.action == "ACCOUNT_ACTIVATED", AuditLog.entity_id == invited_id).count() == 1
        assert db_session.query(AuditLog).filter(AuditLog.action == "MFA_ENROLLED", AuditLog.entity_id == invited_id).count() == 1
        assert db_session.query(AuditLog).filter(AuditLog.action == "MFA_VERIFIED", AuditLog.entity_id == invited_id).count() == 1
        assert db_session.query(AuditLog).filter(AuditLog.action == "USER_LOGIN", AuditLog.entity_id == invited_id).count() == 1

        # 11. A NEW login session records MFA_VERIFIED + USER_LOGIN once, without duplicating MFA_ENROLLED or ACCOUNT_ACTIVATED
        session_state["session_id"] = "sess-2"
        mfa_res_2 = client.post("/api/auth/mfa/complete", json={"action": "verify"})
        assert mfa_res_2.status_code == status.HTTP_200_OK
        assert db_session.query(AuditLog).filter(AuditLog.action == "ACCOUNT_ACTIVATED", AuditLog.entity_id == invited_id).count() == 1
        assert db_session.query(AuditLog).filter(AuditLog.action == "MFA_ENROLLED", AuditLog.entity_id == invited_id).count() == 1
        assert db_session.query(AuditLog).filter(AuditLog.action == "MFA_VERIFIED", AuditLog.entity_id == invited_id).count() == 2
        assert db_session.query(AuditLog).filter(AuditLog.action == "USER_LOGIN", AuditLog.entity_id == invited_id).count() == 2

        # 11. Protected endpoints now succeed
        assert client.get("/api/cases").status_code == status.HTTP_200_OK
    finally:
        if prev_db is not None:
            app.dependency_overrides[get_db] = prev_db
        else:
            app.dependency_overrides.pop(get_db, None)
        if prev_auth is not None:
            app.dependency_overrides[get_authenticated_profile] = prev_auth
        else:
            app.dependency_overrides.pop(get_authenticated_profile, None)
        if prev_cur is not None:
            app.dependency_overrides[get_current_user] = prev_cur


def test_admin_self_deactivation_safeguard(admin_client, admin_user):
    # Admin tries to deactivate their own account
    res = admin_client.patch(
        f"/api/users/{admin_user['id']}/status",
        json={"is_active": False},
    )
    assert res.status_code == status.HTTP_400_BAD_REQUEST
    assert "cannot deactivate their own account" in res.json()["detail"].lower()


def test_investigator_cannot_reset_mfa(investigator_client, investigator_2):
    res = investigator_client.post(f"/api/users/{investigator_2['id']}/reset-mfa")
    assert res.status_code == status.HTTP_403_FORBIDDEN


def test_admin_reset_user_mfa_flow(admin_client, admin_user, investigator_1, db_session):
    # Admin cannot reset their own MFA via self/admin endpoint
    self_res = admin_client.post(f"/api/users/{admin_user['id']}/reset-mfa")
    assert self_res.status_code == status.HTTP_400_BAD_REQUEST

    mock_supabase = MagicMock()
    mock_factor = MagicMock()
    mock_factor.id = "factor-totp-123"
    mock_supabase.auth.admin.mfa.list_factors.return_value = [mock_factor]

    with patch("src.users.service.get_admin_supabase_client", return_value=mock_supabase):
        res = admin_client.post(f"/api/users/{investigator_1['id']}/reset-mfa")
        assert res.status_code == status.HTTP_200_OK
        mock_supabase.auth.admin.mfa.list_factors.assert_called_once_with(
            {"user_id": str(investigator_1["id"])}
        )
        mock_supabase.auth.admin.mfa.delete_factor.assert_called_once_with(
            {"user_id": str(investigator_1["id"]), "id": "factor-totp-123"}
        )

    db_user = db_session.get(Profile, investigator_1["id"])
    assert db_user.tokens_revoked_before is not None
    assert db_user.role == "investigator"

    reset_audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "MFA_RESET", AuditLog.entity_id == investigator_1["id"])
        .first()
    )
    assert reset_audit is not None
    assert reset_audit.details["factors_removed"] == 1


def test_admin_self_demotion_safeguard(admin_client, admin_user):
    # Admin tries to demote themselves to investigator
    res = admin_client.patch(
        f"/api/users/{admin_user['id']}",
        json={"role": "investigator"},
    )
    assert res.status_code == status.HTTP_400_BAD_REQUEST
    assert "cannot demote their own account" in res.json()["detail"].lower()


def test_last_active_admin_safeguard(admin_client, admin_user, db_session):
    # There is only 1 active administrator
    # Try deactivating another admin if any, or changing role
    another_admin = Profile(
        id=uuid.uuid4(),
        full_name="Second Admin",
        role="administrator",
        is_active=True,
        onboarding_status="completed",
    )
    db_session.add(another_admin)
    db_session.commit()

    # Now there are 2 active admins. Deactivating second admin should succeed
    deact_res = admin_client.patch(f"/api/users/{another_admin.id}/status", json={"is_active": False})
    assert deact_res.status_code == status.HTTP_200_OK

    # Now trying to demote the remaining active admin (admin_user) fails
    demote_res = admin_client.patch(f"/api/users/{admin_user['id']}", json={"role": "investigator"})
    assert demote_res.status_code == status.HTTP_400_BAD_REQUEST


def test_self_profile_get_and_patch(investigator_client, investigator_1):
    res = investigator_client.get("/api/users/profile/me")
    assert res.status_code == status.HTTP_200_OK
    assert res.json()["id"] == str(investigator_1["id"])

    # Update name
    patch_res = investigator_client.patch(
        "/api/users/profile/me",
        json={"full_name": "Detective Miller Senior"},
    )
    assert patch_res.status_code == status.HTTP_200_OK
    assert patch_res.json()["full_name"] == "Detective Miller Senior"


def test_admin_supabase_client_uses_extended_timeout():
    from src.users.service import get_admin_supabase_client

    with patch("src.users.service.settings") as mock_settings, patch(
        "src.users.service.create_client"
    ) as mock_create_client:
        mock_settings.supabase_url = "https://example.supabase.co"
        mock_settings.supabase_service_role_key = "test-service-role-key"

        get_admin_supabase_client()

        mock_create_client.assert_called_once()
        options = mock_create_client.call_args.kwargs["options"]
        assert options.httpx_client is not None
        try:
            assert options.httpx_client.timeout.read == 30.0
            assert options.httpx_client.timeout.connect == 10.0
        finally:
            options.httpx_client.close()


def test_get_invite_redirect_url_production_fallback():
    from src.core.config import Settings

    s = Settings(
        _env_file=None,
        database_url="sqlite:///./test.db",
        supabase_url="https://example.supabase.co",
        supabase_publishable_key="pk",
        app_env="production",
        frontend_url="http://localhost:5173",
        cors_origins="https://forensitrack.onrender.com",
    )
    assert s.get_invite_redirect_url() == "https://forensitrack.onrender.com/#/accept-invite"

    s_explicit = Settings(
        _env_file=None,
        database_url="sqlite:///./test.db",
        supabase_url="https://example.supabase.co",
        supabase_publishable_key="pk",
        app_env="production",
        frontend_url="https://app.forensitrack.com",
        cors_origins="https://forensitrack.onrender.com",
    )
    assert s_explicit.get_invite_redirect_url() == "https://app.forensitrack.com/#/accept-invite"

    s_stale_env_invite = Settings(
        _env_file=None,
        database_url="sqlite:///./test.db",
        supabase_url="https://example.supabase.co",
        supabase_publishable_key="pk",
        app_env="production",
        frontend_url="https://forensitrack.vercel.app",
        invite_redirect_url="http://localhost:5173/#/accept-invite",
    )
    assert s_stale_env_invite.get_invite_redirect_url() == "https://forensitrack.vercel.app/#/accept-invite"
