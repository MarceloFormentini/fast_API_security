from app.domains.authorization.service import PERMISSION_CATALOG
from app.domains.users.models import User


def _register_and_login(client, username):
    registration = client.post(
        "/register",
        json={"username": username, "password": "a-strong-test-password"},
    )
    assert registration.status_code == 201
    login = client.post(
        "/login",
        data={"username": username, "password": "a-strong-test-password"},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_default_user_has_minimum_access(client):
    headers = _register_and_login(client, "limited_user")

    assert client.get("/teams", headers=headers).status_code == 200
    denied = client.post(
        "/teams",
        json={"code": "T1", "name": "Team One"},
        headers=headers,
    )
    assert denied.status_code == 403
    assert client.get("/permissions", headers=headers).status_code == 403


def test_admin_starts_with_all_permissions_and_can_edit_role_permissions(
    client,
    admin_auth_headers,
):
    catalog = client.get("/permissions", headers=admin_auth_headers)
    assert catalog.status_code == 200
    assert {permission["name"] for permission in catalog.json()} == set(
        PERMISSION_CATALOG
    )
    page = client.get(
        "/permissions?limit=1&offset=1",
        headers=admin_auth_headers,
    )
    assert page.status_code == 200
    assert len(page.json()) == 1
    roles = client.get("/permissions/roles", headers=admin_auth_headers)
    assert roles.status_code == 200
    role_page = client.get(
        "/permissions/roles?limit=1&offset=1",
        headers=admin_auth_headers,
    )
    assert role_page.status_code == 200
    assert len(role_page.json()) == 1
    roles_by_name = {role["name"]: role for role in roles.json()}
    assert set(roles_by_name["admin"]["permissions"]) == set(PERMISSION_CATALOG)
    assert roles_by_name["user"]["permissions"] == ["teams.read"]

    user_headers = _register_and_login(client, "editable_user")
    updated = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read", "teams.create"]},
        headers=admin_auth_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["permissions"] == ["teams.create", "teams.read"]

    created = client.post(
        "/teams",
        json={"code": "T2", "name": "Team Two"},
        headers=user_headers,
    )
    assert created.status_code == 201

    reverted = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read"]},
        headers=admin_auth_headers,
    )
    assert reverted.status_code == 200
    assert client.post(
        "/teams",
        json={"code": "T3", "name": "Team Three"},
        headers=user_headers,
    ).status_code == 403


def test_role_and_user_assignment_are_admin_controlled_and_prevent_lockout(
    client,
    admin_auth_headers,
    db_session_factory,
):
    user_headers = _register_and_login(client, "role_target")
    with db_session_factory() as db:
        user_id = db.query(User).filter_by(username="role_target").one().id

    assigned = client.put(
        f"/permissions/users/{user_id}/roles",
        json={"roles": ["admin"]},
        headers=admin_auth_headers,
    )
    assert assigned.status_code == 200
    assert assigned.json() == ["admin"]
    assert client.get("/permissions", headers=user_headers).status_code == 200

    cannot_remove_manage = client.put(
        "/permissions/roles/admin/permissions",
        json={"permissions": ["teams.read"]},
        headers=user_headers,
    )
    assert cannot_remove_manage.status_code == 422


def test_permission_update_rejects_unknown_permission_and_non_admin(client):
    headers = _register_and_login(client, "not_admin")
    denied = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read", "unknown.permission"]},
        headers=headers,
    )
    assert denied.status_code == 403


def test_admin_endpoints_validate_roles_permissions_and_prevent_lockout(
    client,
    admin_auth_headers,
    db_session_factory,
):
    unknown_role = client.put(
        "/permissions/roles/missing/permissions",
        json={"permissions": ["teams.read"]},
        headers=admin_auth_headers,
    )
    assert unknown_role.status_code == 404

    unknown_permission = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["missing.permission"]},
        headers=admin_auth_headers,
    )
    assert unknown_permission.status_code == 422

    cannot_delegate_management = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read", "permissions.manage"]},
        headers=admin_auth_headers,
    )
    assert cannot_delegate_management.status_code == 422

    missing_user = client.put(
        "/permissions/users/9999/roles",
        json={"roles": ["user"]},
        headers=admin_auth_headers,
    )
    assert missing_user.status_code == 404

    unknown_user_role = client.put(
        "/permissions/users/1/roles",
        json={"roles": ["missing"]},
        headers=admin_auth_headers,
    )
    assert unknown_user_role.status_code == 422

    with db_session_factory() as db:
        admin_id = db.query(User).filter_by(username="test_admin").one().id
    last_admin_removal = client.put(
        f"/permissions/users/{admin_id}/roles",
        json={"roles": ["user"]},
        headers=admin_auth_headers,
    )
    assert last_admin_removal.status_code == 409
