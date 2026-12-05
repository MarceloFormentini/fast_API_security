from unittest.mock import Mock

from app.core.config import settings
from app.domains.users.models import User
from app.infrastructure.notifications.email import EmailDeliveryError
from tests.helpers import register_user


def test_registration_requires_email_and_rejects_malformed_address(client):
    missing = client.post(
        "/register",
        json={"username": "missing_email", "password": "a-strong-test-password"},
    )
    malformed = client.post(
        "/register",
        json={
            "username": "malformed_email",
            "email": "not-an-email",
            "password": "a-strong-test-password",
        },
    )

    assert missing.status_code == malformed.status_code == 422


def test_signup_requires_verification_before_login_and_verifies_once(
    client,
    db_session_factory,
    email_outbox,
):
    registration = register_user(
        client,
        "unverified_user",
        email="Person@Example.com",
        verify_email=False,
    )

    assert registration.status_code == 201
    assert registration.json()["email"] == "person@example.com"
    assert registration.json()["email_verified"] is False
    assert email_outbox["verification"][0][0] == "person@example.com"

    login = client.post(
        "/login",
        data={"username": "unverified_user", "password": "a-strong-test-password"},
    )
    assert login.status_code == 403
    assert login.json()["detail"] == "Email verification required"

    token = email_outbox["verification"][0][1]
    verified = client.get("/email/verify", params={"token": token})
    assert verified.status_code == 200
    assert verified.headers["cache-control"] == "no-store"
    assert verified.headers["referrer-policy"] == "no-referrer"
    assert verified.json() == {"message": "Email verified"}
    assert client.get("/email/verify", params={"token": token}).status_code == 400
    assert client.post(
        "/login",
        data={"username": "unverified_user", "password": "a-strong-test-password"},
    ).status_code == 200

    with db_session_factory() as db:
        user = db.query(User).filter_by(username="unverified_user").one()
        assert user.email == "person@example.com"
        assert user.email_verified is True


def test_resending_verification_replaces_token_without_account_enumeration(
    client,
    email_outbox,
):
    registration = register_user(
        client,
        "resend_user",
        verify_email=False,
    )
    assert registration.status_code == 201
    original_token = email_outbox["verification"][-1][1]

    resend = client.post(
        "/email/verification/request",
        json={"email": "resend_user@example.com"},
    )
    unknown = client.post(
        "/email/verification/request",
        json={"email": "missing@example.com"},
    )

    assert resend.status_code == unknown.status_code == 200
    assert resend.json() == unknown.json()
    assert resend.headers["cache-control"] == "no-store"
    assert len(email_outbox["verification"]) == 2
    replacement_token = email_outbox["verification"][-1][1]
    assert replacement_token != original_token
    assert client.get(
        "/email/verify",
        params={"token": original_token},
    ).status_code == 400
    assert client.get(
        "/email/verify",
        params={"token": replacement_token},
    ).status_code == 200


def test_email_address_must_be_unique(client):
    assert register_user(client, "first_email_owner").status_code == 201

    duplicate = client.post(
        "/register",
        json={
            "username": "second_email_owner",
            "email": "first_email_owner@example.com",
            "password": "a-strong-test-password",
        },
    )

    assert duplicate.status_code == 409


def test_unverified_account_cannot_receive_password_reset(client, email_outbox):
    registration = register_user(
        client,
        "unverified_reset",
        verify_email=False,
    )
    assert registration.status_code == 201

    response = client.post(
        "/forgot-password",
        json={"username": "unverified_reset"},
    )

    assert response.status_code == 200
    assert "reset_token" not in response.json()
    assert email_outbox["reset"] == []


def test_password_reset_token_is_sent_only_by_email(client, email_outbox):
    assert register_user(client, "verified_reset").status_code == 201

    response = client.post(
        "/forgot-password",
        json={"username": "verified_reset"},
    )

    assert response.status_code == 200
    assert response.json() == {
        "message": "If the account exists, password reset instructions were sent"
    }
    assert response.headers["cache-control"] == "no-store"
    assert email_outbox["reset"][0][0] == "verified_reset@example.com"
    assert email_outbox["reset"][0][1]
    assert "reset_token" not in response.json()


def test_password_reset_smtp_failure_is_reported(client, monkeypatch):
    assert register_user(client, "reset_smtp_failure").status_code == 201
    monkeypatch.setattr(
        "app.api.v1.auth.email_notifier.send_password_reset",
        Mock(side_effect=EmailDeliveryError("provider unavailable")),
    )

    response = client.post(
        "/forgot-password",
        json={"username": "reset_smtp_failure"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Email delivery is temporarily unavailable"


def test_unknown_password_reset_reports_smtp_outage_too(client, monkeypatch):
    monkeypatch.setattr(
        "app.api.v1.auth.email_notifier.check_connection",
        Mock(side_effect=EmailDeliveryError("provider unavailable")),
    )

    response = client.post(
        "/forgot-password",
        json={"username": "does_not_exist"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Email delivery is temporarily unavailable"


def test_smtp_failure_is_reported_without_claiming_delivery(
    client,
    db_session_factory,
    monkeypatch,
):
    monkeypatch.setattr(
        "app.api.v1.auth.email_notifier.send_email_verification",
        Mock(side_effect=EmailDeliveryError("provider unavailable")),
    )

    response = client.post(
        "/register",
        json={
            "username": "smtp_failure",
            "email": "smtp_failure@example.com",
            "password": "a-strong-test-password",
        },
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Email delivery is temporarily unavailable"
    with db_session_factory() as db:
        user = db.query(User).filter_by(username="smtp_failure").one()
        assert user.email_verified is False


def test_verification_resend_is_rate_limited(client, monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_VERIFICATION_RATE_LIMIT", 1)
    register_user(client, "rate_limit_email", verify_email=False)

    first = client.post(
        "/email/verification/request",
        json={"email": "rate_limit_email@example.com"},
    )
    second = client.post(
        "/email/verification/request",
        json={"email": "rate_limit_email@example.com"},
    )

    assert first.status_code == 200
    assert second.status_code == 429
