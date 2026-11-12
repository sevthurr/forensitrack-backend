import uuid
from unittest.mock import MagicMock, patch
from fastapi import status
from src.entities.models import Profile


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
        json={"email": "new@forensitrack.local", "password": "Password123!", "full_name": "Test", "role": "investigator"},
    )
    assert res_post.status_code == status.HTTP_403_FORBIDDEN


def test_create_user_admin_flow(admin_client):
    mock_supabase = MagicMock()
    fake_user_id = uuid.uuid4()
    mock_supabase.auth.admin.create_user.return_value = MagicMock(
        user=MagicMock(id=str(fake_user_id))
    )

    with patch("src.users.service.get_admin_supabase_client", return_value=mock_supabase):
        res = admin_client.post(
            "/api/users",
            json={
                "email": "investigator.new@forensitrack.com",
                "password": "SecurePassword2026!",
                "full_name": "New Forensic Agent",
                "role": "investigator",
            },
        )
        assert res.status_code == status.HTTP_201_CREATED
        data = res.json()
        assert data["full_name"] == "New Forensic Agent"
        assert data["role"] == "investigator"
        assert data["is_active"] is True


def test_admin_self_deactivation_safeguard(admin_client, admin_user):
    # Admin tries to deactivate their own account
    res = admin_client.patch(
        f"/api/users/{admin_user['id']}/status",
        json={"is_active": False},
    )
    assert res.status_code == status.HTTP_400_BAD_REQUEST
    assert "cannot deactivate their own account" in res.json()["detail"].lower()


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
