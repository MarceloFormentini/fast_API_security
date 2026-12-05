from datetime import datetime, timedelta, timezone

import jwt
from pydantic import SecretStr
from starlette.requests import Request

from app.core.config import settings
from app.core.mfa import generate_totp_code, verify_totp_code
from app.api.v1.auth import _client_ip
from app.domains.authentication.models import MFARecoveryCode
from app.domains.security_audit.models import SecurityAuditLog
from app.domains.users.models import User
from tests.helpers import register_user


def test_registration_can_be_disabled(client):
    settings.ALLOW_PUBLIC_REGISTRATION = False

    response = client.post(
        "/register",
        json={
            "username": "closed_user",
            "email": "closed@example.com",
            "password": "a-strong-test-password",
        },
    )

    assert response.status_code == 403


def test_registration_normalizes_username_and_hides_password_hash(client):
    response = client.post(
        "/register",
        json={
            "username": "New_User",
            "email": "new_user@example.com",
            "password": "a-strong-test-password",
        },
    )

    assert response.status_code == 201
    assert response.json() == {
        "id": 1,
        "username": "new_user",
        "email": "new_user@example.com",
        "email_verified": False,
    }
    assert "hashed_password" not in response.json()


def test_registration_reserves_configured_admin_username(client, monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "root_admin")

    response = client.post(
        "/register",
        json={
            "username": "Root_Admin",
            "email": "root_admin@example.com",
            "password": "a-strong-test-password",
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "This username is reserved"


def test_registration_rejects_invalid_username_and_short_password(client):
    invalid_username = client.post(
        "/register",
        json={
            "username": "not a valid name",
            "email": "invalid@example.com",
            "password": "a-strong-test-password",
        },
    )
    short_password = client.post(
        "/register",
        json={
            "username": "valid_user",
            "email": "valid_user@example.com",
            "password": "short",
        },
    )

    assert invalid_username.status_code == 422
    assert short_password.status_code == 422


def test_registration_accepts_password_over_bcrypt_byte_limit(client):
    response = client.post(
        "/register",
        json={
            "username": "long_password",
            "email": "long_password@example.com",
            "password": "é" * 37,
        },
    )

    assert response.status_code == 201


def test_duplicate_usernames_are_case_insensitive_conflicts(client):
    assert client.post(
        "/register",
        json={
            "username": "Case_User",
            "email": "first_case@example.com",
            "password": "a-strong-test-password",
        },
    ).status_code == 201

    response = client.post(
        "/register",
        json={
            "username": "case_user",
            "email": "second_case@example.com",
            "password": "another-strong-password",
        },
    )

    assert response.status_code == 409


def test_login_returns_signed_token_with_required_claims(client):
    assert register_user(client, "token_user").status_code == 201

    response = client.post(
        "/login",
        data={"username": "token_user", "password": "a-strong-test-password"},
    )

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert response.json()["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    payload = jwt.decode(
        response.json()["access_token"],
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
        options={"require": ["exp", "iat", "iss", "sub", "aud"]},
    )
    assert payload["sub"] == "1"
    assert payload["sid"]
    assert payload["aud"] == settings.JWT_AUDIENCE
    assert jwt.get_unverified_header(response.json()["access_token"])["kid"] == (
        settings.JWT_ACTIVE_KEY_ID
    )
    assert len(response.json()["refresh_token"]) >= 64


def test_totp_setup_enable_login_recovery_and_disable(
    client,
    db_session_factory,
    auth_headers,
    monkeypatch,
):
    fixed_timestamp = 1_700_000_000
    monkeypatch.setattr(
        "app.domains.authentication.service.verify_totp_code",
        lambda secret, code: verify_totp_code(
            secret,
            code,
            timestamp=fixed_timestamp,
        ),
    )
    status = client.get("/mfa", headers=auth_headers)
    assert status.status_code == 200
    assert status.json() == {"enabled": False}

    invalid_password = client.post(
        "/mfa/setup",
        headers=auth_headers,
        json={"password": "wrong-password"},
    )
    assert invalid_password.status_code == 401

    setup = client.post(
        "/mfa/setup",
        headers=auth_headers,
        json={"password": "a-strong-test-password"},
    )
    assert setup.status_code == 200
    assert setup.headers["cache-control"] == "no-store"
    secret = setup.json()["secret"]
    assert setup.json()["provisioning_uri"].startswith("otpauth://totp/")
    with db_session_factory() as db:
        user = db.query(User).filter_by(username="test_user").one()
        assert user.mfa_secret != secret
        assert not user.mfa_enabled

    wrong_code = next(
        f"{candidate:06d}"
        for candidate in range(1_000_000)
        if verify_totp_code(
            secret,
            f"{candidate:06d}",
            timestamp=fixed_timestamp,
        )
        is None
    )
    assert client.post(
        "/mfa/enable",
        headers=auth_headers,
        json={"code": wrong_code},
    ).status_code == 400
    counter = fixed_timestamp // 30
    totp_code = generate_totp_code(secret, counter)
    enabled = client.post(
        "/mfa/enable",
        headers=auth_headers,
        json={"code": totp_code},
    )
    assert enabled.status_code == 200
    assert enabled.headers["cache-control"] == "no-store"
    recovery_codes = enabled.json()["recovery_codes"]
    assert len(recovery_codes) == 10
    assert client.get("/mfa", headers=auth_headers).json() == {"enabled": True}
    assert client.post(
        "/mfa/setup",
        headers=auth_headers,
        json={"password": "a-strong-test-password"},
    ).status_code == 409
    with db_session_factory() as db:
        assert db.query(MFARecoveryCode).count() == 10

    login_data = {
        "username": "test_user",
        "password": "a-strong-test-password",
    }
    assert client.post("/login", data=login_data).status_code == 401
    assert client.post(
        "/login",
        data={**login_data, "mfa_code": wrong_code},
    ).status_code == 401

    next_totp_code = generate_totp_code(secret, counter + 1)
    totp_login = client.post(
        "/login",
        data={**login_data, "mfa_code": next_totp_code},
    )
    assert totp_login.status_code == 200
    assert client.post(
        "/login",
        data={**login_data, "mfa_code": next_totp_code},
    ).status_code == 401

    recovery_login = client.post(
        "/login",
        data={**login_data, "mfa_code": recovery_codes[0]},
    )
    assert recovery_login.status_code == 200
    assert client.post(
        "/login",
        data={**login_data, "mfa_code": recovery_codes[0]},
    ).status_code == 401

    disabled = client.post(
        "/mfa/disable",
        headers=auth_headers,
        json={
            "password": "a-strong-test-password",
            "code": recovery_codes[1],
        },
    )
    assert disabled.status_code == 204
    assert client.get("/mfa", headers=auth_headers).json() == {"enabled": False}
    assert client.post("/login", data=login_data).status_code == 200
    with db_session_factory() as db:
        assert db.query(MFARecoveryCode).count() == 0
        user = db.query(User).filter_by(username="test_user").one()
        events = (
            db.query(SecurityAuditLog)
            .filter(SecurityAuditLog.user_id == user.id)
            .filter(SecurityAuditLog.event_type.like("auth.mfa.%"))
            .all()
        )
        assert [(event.event_type, event.result) for event in events] == [
            ("auth.mfa.enable", "failure"),
            ("auth.mfa.enable", "success"),
            ("auth.mfa.disable", "success"),
        ]
        assert secret not in str(events)
        assert all(code not in str(events) for code in recovery_codes)


    def test_mfa_management_endpoints_are_rate_limited_and_not_cached(
        client,
        auth_headers,
        monkeypatch,
    ):
        monkeypatch.setattr(settings, "MFA_RATE_LIMIT", 1)

        setup = client.post(
            "/mfa/setup",
            headers=auth_headers,
            json={"password": "a-strong-test-password"},
        )
        blocked = client.post(
            "/mfa/enable",
            headers=auth_headers,
            json={"code": "000000"},
        )

        assert setup.status_code == 200
        assert setup.headers["cache-control"] == "no-store"
        assert blocked.status_code == 429


def test_mfa_disable_requires_password_and_enabled_mfa(
    client,
    auth_headers,
    monkeypatch,
):
    fixed_timestamp = 1_700_000_000
    monkeypatch.setattr(
        "app.domains.authentication.service.verify_totp_code",
        lambda secret, code: verify_totp_code(
            secret,
            code,
            timestamp=fixed_timestamp,
        ),
    )
    not_enabled = client.post(
        "/mfa/disable",
        headers=auth_headers,
        json={"password": "a-strong-test-password", "code": "123456"},
    )
    assert not_enabled.status_code == 409

    setup = client.post(
        "/mfa/setup",
        headers=auth_headers,
        json={"password": "a-strong-test-password"},
    )
    secret = setup.json()["secret"]
    code = generate_totp_code(secret, fixed_timestamp // 30)
    assert client.post(
        "/mfa/enable",
        headers=auth_headers,
        json={"code": code},
    ).status_code == 200

    wrong_password = client.post(
        "/mfa/disable",
        headers=auth_headers,
        json={"password": "wrong-password", "code": code},
    )
    assert wrong_password.status_code == 401


def test_login_has_same_error_for_unknown_user_and_wrong_password(client):
    unknown_user = client.post(
        "/login",
        data={"username": "missing_user", "password": "a-strong-test-password"},
    )
    assert register_user(client, "known_user").status_code == 201
    wrong_password = client.post(
        "/login",
        data={"username": "known_user", "password": "a-different-test-password"},
    )

    assert unknown_user.status_code == wrong_password.status_code == 401
    assert unknown_user.json() == wrong_password.json()


def test_team_access_rejects_malformed_and_expired_tokens(client):
    malformed = client.get(
        "/teams",
        headers={"Authorization": "Bearer not-a-valid-token"},
    )
    expired_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    expired_token = jwt.encode(
        {
            "sub": "1",
            "iss": settings.JWT_ISSUER,
            "iat": expired_at - timedelta(minutes=1),
            "exp": expired_at,
        },
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
    )
    expired = client.get(
        "/teams",
        headers={"Authorization": f"Bearer {expired_token}"},
    )

    assert malformed.status_code == expired.status_code == 401


def test_team_access_rejects_token_with_invalid_signature(client, auth_headers):
    access_token = auth_headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(
        access_token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )
    token_header = jwt.get_unverified_header(access_token)
    forged_token = jwt.encode(
        payload,
        "invalid-signing-secret-that-is-not-configured",
        algorithm="HS256",
        headers=token_header,
    )

    response = client.get(
        "/teams",
        headers={"Authorization": f"Bearer {forged_token}"},
    )

    assert response.status_code == 401


def test_team_access_rejects_missing_or_wrong_audience(client, auth_headers):
    access_token = auth_headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(
        access_token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )

    wrong_audience = {**payload, "aud": "another-application"}
    wrong_audience_token = jwt.encode(
        wrong_audience,
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
    )
    missing_audience = dict(payload)
    missing_audience.pop("aud")
    missing_audience_token = jwt.encode(
        missing_audience,
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
    )

    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {wrong_audience_token}"},
    ).status_code == 401
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {missing_audience_token}"},
    ).status_code == 401


def test_team_access_rejects_missing_session_id_or_wrong_issuer(client, auth_headers):
    access_token = auth_headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(
        access_token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )

    missing_sid = dict(payload)
    missing_sid.pop("sid")
    missing_sid_token = jwt.encode(
        missing_sid,
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
        headers={"kid": settings.JWT_ACTIVE_KEY_ID},
    )

    wrong_issuer = {**payload, "iss": "another-issuer"}
    wrong_issuer_token = jwt.encode(
        wrong_issuer,
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
        headers={"kid": settings.JWT_ACTIVE_KEY_ID},
    )

    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {missing_sid_token}"},
    ).status_code == 401
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {wrong_issuer_token}"},
    ).status_code == 401


def test_team_access_accepts_previous_key_during_rotation(
    client,
    auth_headers,
    monkeypatch,
):
    current_token = auth_headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(
        current_token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )
    monkeypatch.setattr(
        settings,
        "JWT_KEYS",
        {
            "active": settings.SECRET_KEY,
            "previous": SecretStr("p" * 40),
        },
    )
    monkeypatch.setattr(settings, "JWT_ACTIVE_KEY_ID", "active")
    previous_token = jwt.encode(
        payload,
        "p" * 40,
        algorithm="HS256",
        headers={"kid": "previous"},
    )

    response = client.get(
        "/teams",
        headers={"Authorization": f"Bearer {previous_token}"},
    )

    assert response.status_code == 200


def test_team_access_rejects_unknown_key_id(client, auth_headers):
    current_token = auth_headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(
        current_token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )
    token = jwt.encode(
        payload,
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
        headers={"kid": "unknown"},
    )

    response = client.get(
        "/teams",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_change_password_requires_current_password_and_revokes_sessions(
    client,
    auth_headers,
    db_session_factory,
):
    response = client.post(
        "/password/change",
        headers=auth_headers,
        json={
            "current_password": "a-strong-test-password",
            "new_password": "a-new-strong-password",
        },
    )
    assert response.status_code == 204

    assert client.post(
        "/login",
        data={
            "username": "test_user",
            "password": "a-strong-test-password",
        },
    ).status_code == 401
    assert client.post(
        "/login",
        data={
            "username": "test_user",
            "password": "a-new-strong-password",
        },
    ).status_code == 200
    assert client.get("/sessions", headers=auth_headers).status_code == 401
    with db_session_factory() as db:
        user = db.query(User).filter_by(username="test_user").one()
        assert (
            db.query(SecurityAuditLog.event_type, SecurityAuditLog.result)
            .filter(SecurityAuditLog.user_id == user.id)
            .filter(SecurityAuditLog.event_type == "auth.password.change")
            .one()
            == ("auth.password.change", "success")
        )


def test_password_reset_request_and_confirm(
    client,
    db_session_factory,
    email_outbox,
):
    assert register_user(client, "reset_user").status_code == 201

    login = client.post(
        "/login",
        data={"username": "reset_user", "password": "a-strong-test-password"},
    )
    assert login.status_code == 200
    old_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    request = client.post(
        "/forgot-password",
        json={"username": "reset_user"},
    )
    assert request.status_code == 200
    assert "reset_token" not in request.json()
    reset_token = email_outbox["reset"][-1][1]
    assert reset_token

    confirm = client.post(
        "/reset-password",
        json={
            "token": reset_token,
            "new_password": "another-strong-password",
        },
    )
    assert confirm.status_code == 204
    assert client.get("/sessions", headers=old_headers).status_code == 401
    assert client.post(
        "/login",
        data={"username": "reset_user", "password": "a-strong-test-password"},
    ).status_code == 401
    assert client.post(
        "/login",
        data={"username": "reset_user", "password": "another-strong-password"},
    ).status_code == 200

    reused = client.post(
        "/reset-password",
        json={
            "token": reset_token,
            "new_password": "yet-another-password",
        },
    )
    assert reused.status_code == 400
    with db_session_factory() as db:
        user = db.query(User).filter_by(username="reset_user").one()
        events = (
            db.query(SecurityAuditLog)
            .filter(SecurityAuditLog.event_type.startswith("auth.password"))
            .all()
        )
        assert [(event.event_type, event.result) for event in events] == [
            ("auth.password_reset.requested", "success"),
            ("auth.password.reset", "success"),
            ("auth.password.reset", "failure"),
        ]
        assert [event.user_id for event in events] == [user.id, user.id, None]
        assert reset_token not in str(events)


def test_legacy_token_without_key_id_can_be_disabled(
    client,
    auth_headers,
    monkeypatch,
):
    current_token = auth_headers["Authorization"].removeprefix("Bearer ")
    payload = jwt.decode(
        current_token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )
    token = jwt.encode(
        payload,
        settings.SECRET_KEY.get_secret_value(),
        algorithm="HS256",
    )
    monkeypatch.setattr(settings, "JWT_ACCEPT_LEGACY_TOKENS", False)

    response = client.get(
        "/teams",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_deactivated_user_cannot_use_existing_token(
    client,
    db_session_factory,
    auth_headers,
):
    with db_session_factory() as db:
        user = db.query(User).filter(User.username == "test_user").one()
        user.is_active = False
        db.commit()

    assert client.get("/teams", headers=auth_headers).status_code == 401


def test_deactivated_user_cannot_login(client, db_session_factory):
    assert register_user(client, "inactive_login").status_code == 201
    with db_session_factory() as db:
        user = db.query(User).filter_by(username="inactive_login").one()
        user.is_active = False
        db.commit()

    response = client.post(
        "/login",
        data={"username": "inactive_login", "password": "a-strong-test-password"},
    )

    assert response.status_code == 401


def test_login_rate_limit_returns_retry_after(client):
    for _ in range(10):
        response = client.post(
            "/login",
            data={"username": "locked_user", "password": "invalid"},
        )
        assert response.status_code == 401

    limited = client.post(
        "/login",
        data={"username": "locked_user", "password": "invalid"},
    )
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_client_ip_uses_forwarded_header_only_for_trusted_proxies(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "10.0.0.0/24")
    trusted_request = Request(
        {
            "type": "http",
            "client": ("10.0.0.5", 1234),
            "headers": [(b"x-forwarded-for", b"198.51.100.99, 203.0.113.10, 10.0.0.5")],
        }
    )
    untrusted_request = Request(
        {
            "type": "http",
            "client": ("198.51.100.20", 1234),
            "headers": [(b"x-forwarded-for", b"203.0.113.10")],
        }
    )

    assert _client_ip(trusted_request) == "203.0.113.10"
    assert _client_ip(untrusted_request) == "198.51.100.20"
