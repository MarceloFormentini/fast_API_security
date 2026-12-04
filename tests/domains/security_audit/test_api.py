from uuid import UUID

from starlette.requests import Request

from app.core.config import settings
from app.domains.security_audit.models import SecurityAuditLog
from app.domains.users.models import User
from app.utils.request import get_client_ip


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
    return login.json()


def test_authentication_audit_records_context_without_credentials(
    client,
    db_session_factory,
):
    registration = client.post(
        "/register",
        json={"username": "audited_user", "password": "a-strong-test-password"},
    )
    assert registration.status_code == 201

    correlation_id = "0b364d12-19da-4815-8357-36041816af39"
    login = client.post(
        "/login",
        data={
            "username": "audited_user",
            "password": "a-strong-test-password",
        },
        headers={
            "User-Agent": "Audit Test Client",
            "X-Correlation-ID": correlation_id,
        },
    )
    assert login.status_code == 200
    assert login.headers["X-Correlation-ID"] == correlation_id

    failed_login = client.post(
        "/login",
        data={"username": "audited_user", "password": "incorrect-password"},
    )
    assert failed_login.status_code == 401
    UUID(failed_login.headers["X-Correlation-ID"])

    with db_session_factory() as db:
        user = db.query(User).filter_by(username="audited_user").one()
        events = (
            db.query(SecurityAuditLog)
            .filter(SecurityAuditLog.user_id == user.id)
            .order_by(SecurityAuditLog.id)
            .all()
        )

        assert [event.event_type for event in events] == [
            "identity.user.created",
            "auth.login",
            "auth.login",
        ]
        assert [event.result for event in events] == [
            "success",
            "success",
            "failure",
        ]
        assert events[1].correlation_id == correlation_id
        assert events[1].ip_address == "testclient"
        assert events[1].user_agent == "Audit Test Client"
        assert all(event.details is None for event in events)
        assert login.json()["access_token"] not in str(events)
        assert login.json()["refresh_token"] not in str(events)
        assert "a-strong-test-password" not in str(events)


def test_audit_records_team_and_authorization_changes(
    client,
    admin_auth_headers,
    db_session_factory,
):
    created_team = client.post(
        "/teams",
        json={"code": "AUDIT", "name": "Audited Team"},
        headers=admin_auth_headers,
    )
    assert created_team.status_code == 201

    permission_update = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read", "teams.create"]},
        headers=admin_auth_headers,
    )
    assert permission_update.status_code == 200

    registration = client.post(
        "/register",
        json={"username": "role_audit_target", "password": "a-strong-test-password"},
    )
    assert registration.status_code == 201
    with db_session_factory() as db:
        actor = db.query(User).filter_by(username="test_admin").one()
        target = db.query(User).filter_by(username="role_audit_target").one()
        target_user_id = target.id

    role_update = client.put(
        f"/permissions/users/{target_user_id}/roles",
        json={"roles": ["user"]},
        headers=admin_auth_headers,
    )
    assert role_update.status_code == 200

    with db_session_factory() as db:
        actor = db.query(User).filter_by(username="test_admin").one()
        events = (
            db.query(SecurityAuditLog)
            .filter(SecurityAuditLog.user_id == actor.id)
            .order_by(SecurityAuditLog.id)
            .all()
        )
        team_event = next(event for event in events if event.event_type == "team.created")
        permission_event = next(
            event
            for event in events
            if event.event_type == "authorization.role_permissions.updated"
        )
        role_event = next(
            event
            for event in events
            if event.event_type == "authorization.user_roles.updated"
        )

        assert team_event.result == "success"
        assert team_event.details == {"team_id": created_team.json()["id"]}
        assert permission_event.result == "success"
        assert permission_event.details == {
            "role_name": "user",
            "permissions": ["teams.create", "teams.read"],
        }
        assert role_event.result == "success"
        assert role_event.details == {
            "target_user_id": target_user_id,
            "roles": ["user"],
        }


def test_refresh_and_logout_are_audited(client, db_session_factory):
    tokens = _register_and_login(client, "session_audit_user")
    refreshed = client.post(
        "/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200
    refreshed_tokens = refreshed.json()

    logout = client.post(
        "/logout",
        headers={"Authorization": f"Bearer {refreshed_tokens['access_token']}"},
    )
    assert logout.status_code == 204

    with db_session_factory() as db:
        user = db.query(User).filter_by(username="session_audit_user").one()
        events = (
            db.query(SecurityAuditLog.event_type, SecurityAuditLog.result)
            .filter(SecurityAuditLog.user_id == user.id)
            .all()
        )
        assert ("auth.refresh", "success") in events
        assert ("auth.logout", "success") in events
        assert all(
            event_type not in {"access_token", "refresh_token"}
            for event_type, _ in events
        )


def test_invalid_correlation_id_is_replaced(client):
    response = client.get(
        "/teams",
        headers={"X-Correlation-ID": "x" * 36},
    )

    assert response.status_code == 401
    generated_id = response.headers["X-Correlation-ID"]
    assert generated_id != "x" * 36
    UUID(generated_id)


def test_invalid_password_operations_are_audited(client, auth_headers):
    missing_current_password = client.post(
        "/password/change",
        headers=auth_headers,
        json={"new_password": "another-strong-password"},
    )
    assert missing_current_password.status_code == 422

    wrong_current_password = client.post(
        "/password/change",
        headers=auth_headers,
        json={
            "current_password": "incorrect-password",
            "new_password": "another-strong-password",
        },
    )
    assert wrong_current_password.status_code == 401

    missing_reset_username = client.post("/forgot-password", json={})
    assert missing_reset_username.status_code == 422

    missing_reset_password = client.post(
        "/reset-password",
        json={"token": "x" * 32},
    )
    assert missing_reset_password.status_code == 422


def _request_with_ip(
    client_host: str | None,
    forwarded_for: str | None = None,
) -> Request:
    headers = (
        [(b"x-forwarded-for", forwarded_for.encode())]
        if forwarded_for is not None
        else []
    )
    client = (client_host, 1234) if client_host is not None else None
    return Request({"type": "http", "client": client, "headers": headers})


def test_client_ip_helper_handles_missing_client_and_invalid_proxy(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "invalid-proxy")

    assert get_client_ip(_request_with_ip(None)) == "unknown"
    assert get_client_ip(_request_with_ip("10.0.0.5")) == "10.0.0.5"


def test_client_ip_helper_uses_forwarded_chain_only_when_trusted(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "10.0.0.0/24")
    assert get_client_ip(_request_with_ip("10.0.0.5")) == "10.0.0.5"
    assert (
        get_client_ip(_request_with_ip("10.0.0.5", "203.0.113.10, invalid-ip"))
        == "203.0.113.10"
    )
    assert (
        get_client_ip(_request_with_ip("10.0.0.5", "10.0.0.6"))
        == "10.0.0.5"
    )


def test_client_ip_helper_ignores_invalid_proxy_entries_in_forwarded_chain(
    monkeypatch,
):
    monkeypatch.setattr(
        settings,
        "TRUSTED_PROXY_IPS",
        "10.0.0.5,invalid-proxy",
    )

    assert (
        get_client_ip(_request_with_ip("10.0.0.5", "203.0.113.10"))
        == "203.0.113.10"
    )
