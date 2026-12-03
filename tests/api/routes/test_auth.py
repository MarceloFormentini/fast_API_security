from datetime import datetime, timedelta, timezone

import jwt
from pydantic import SecretStr
from starlette.requests import Request

from app.core.config import settings
from app.api.routes.auth import _client_ip
from app.models.user import User


def test_registration_can_be_disabled(client):
    settings.ALLOW_PUBLIC_REGISTRATION = False

    response = client.post(
        "/register",
        json={"username": "closed_user", "password": "a-strong-test-password"},
    )

    assert response.status_code == 403


def test_registration_normalizes_username_and_hides_password_hash(client):
    response = client.post(
        "/register",
        json={"username": "New_User", "password": "a-strong-test-password"},
    )

    assert response.status_code == 201
    assert response.json() == {"id": 1, "username": "new_user"}
    assert "hashed_password" not in response.json()


def test_registration_reserves_configured_admin_username(client, monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "root_admin")

    response = client.post(
        "/register",
        json={"username": "Root_Admin", "password": "a-strong-test-password"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "This username is reserved"


def test_registration_rejects_invalid_username_and_short_password(client):
    invalid_username = client.post(
        "/register",
        json={"username": "not a valid name", "password": "a-strong-test-password"},
    )
    short_password = client.post(
        "/register",
        json={"username": "valid_user", "password": "short"},
    )

    assert invalid_username.status_code == 422
    assert short_password.status_code == 422


def test_registration_accepts_password_over_bcrypt_byte_limit(client):
    response = client.post(
        "/register",
        json={"username": "long_password", "password": "é" * 37},
    )

    assert response.status_code == 201


def test_duplicate_usernames_are_case_insensitive_conflicts(client):
    assert client.post(
        "/register",
        json={"username": "Case_User", "password": "a-strong-test-password"},
    ).status_code == 201

    response = client.post(
        "/register",
        json={"username": "case_user", "password": "another-strong-password"},
    )

    assert response.status_code == 409


def test_login_returns_signed_token_with_required_claims(client):
    assert client.post(
        "/register",
        json={"username": "token_user", "password": "a-strong-test-password"},
    ).status_code == 201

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


def test_login_has_same_error_for_unknown_user_and_wrong_password(client):
    unknown_user = client.post(
        "/login",
        data={"username": "missing_user", "password": "a-strong-test-password"},
    )
    assert client.post(
        "/register",
        json={"username": "known_user", "password": "a-strong-test-password"},
    ).status_code == 201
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
    assert client.post(
        "/register",
        json={"username": "inactive_login", "password": "a-strong-test-password"},
    ).status_code == 201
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
