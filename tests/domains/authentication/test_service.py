from unittest.mock import Mock

import bcrypt
import pytest
from fastapi import HTTPException

from datetime import datetime, timedelta, timezone

from app.domains.authentication.models import (
    AuthSession,
    EmailVerificationToken,
    RefreshToken,
)
from app.domains.authentication.schemas import Token, UserCreate
from app.domains.users.models import User
from app.infrastructure.repositories.users import UserRepository
from app.core.security import hash_password, hash_refresh_token
from app.domains.authentication.service import AuthService
from app.domains.authentication import service as auth_service_module


@pytest.fixture(autouse=True)
def mock_registration_email_validation(monkeypatch):
    monkeypatch.setattr(
        auth_service_module,
        "validate_registration_email",
        lambda email: email.casefold(),
    )


def _verify_email(service, db, username):
    user = service.repository.get_by_username(db, username)
    token = service.create_email_verification_token(db, user.id)
    service.verify_email(db, token)


def test_auth_service_registers_and_authenticates(db_session_factory):
    service = AuthService(UserRepository())
    with db_session_factory() as db:
        user = service.register(
            db,
            UserCreate(username="service_user", email="valid@example.com", password="service-password"),
        )
        _verify_email(service, db, "service_user")
        token = service.authenticate(db, "SERVICE_USER", "service-password")

        assert user.username == "service_user"
        assert isinstance(token, Token)
        assert token.refresh_token
        stored_refresh = db.query(RefreshToken).one()
        assert stored_refresh.token_hash == hash_refresh_token(token.refresh_token)
        assert token.refresh_token not in stored_refresh.token_hash
        assert db.query(AuthSession).one().user_id == user.id
        with pytest.raises(HTTPException) as error:
            service.register(
                db,
                UserCreate(username="service_user", email="valid@example.com", password="another-password"),
            )
        assert error.value.status_code == 409


def test_auth_service_rolls_back_duplicate_insert_race(db_session_factory, monkeypatch):
    repository = UserRepository()
    service = AuthService(repository)
    with db_session_factory() as db:
        service.register(
            db,
            UserCreate(username="race_user", email="race_first@example.com", password="race-user-password"),
        )
        monkeypatch.setattr(
            repository,
            "get_by_username",
            Mock(return_value=None),
        )
        monkeypatch.setattr(repository, "get_by_email", Mock(return_value=None))

        with pytest.raises(HTTPException) as error:
            service.register(
                db,
                UserCreate(username="race_user", email="race_second@example.com", password="race-user-password"),
            )

        assert error.value.status_code == 409
        assert db.is_active


def test_auth_service_rejects_invalid_password_for_existing_user(db_session_factory):
    service = AuthService(UserRepository())
    with db_session_factory() as db:
        service.register(
            db,
            UserCreate(username="known_user", email="valid@example.com", password="known-user-password"),
        )

        _verify_email(service, db, "known_user")
        with pytest.raises(HTTPException) as error:
            service.authenticate(db, "known_user", "wrong-password")

        assert error.value.status_code == 401


def test_authentication_upgrades_legacy_bcrypt_hash(db_session_factory):
    service = AuthService(UserRepository())
    password = "legacy-account-password"
    legacy_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=4),
    ).decode("ascii")

    with db_session_factory() as db:
        user = service.register(
            db,
            UserCreate(username="legacy_user", email="valid@example.com", password=password),
        )
        user.hashed_password = legacy_hash
        db.commit()
        _verify_email(service, db, "legacy_user")
        user_id = user.id

        token = service.authenticate(db, "legacy_user", password)

        assert token.access_token
        upgraded_user = db.get(User, user_id)
        assert upgraded_user.hashed_password.startswith("$pepper$$argon2id$")
        assert upgraded_user.hashed_password != legacy_hash


def test_email_verification_rejects_expired_token(db_session_factory):
    service = AuthService(UserRepository())
    with db_session_factory() as db:
        user = service.register(
            db,
            UserCreate(
                username="expired_email",
                email="expired@example.com",
                password="a-strong-test-password",
            ),
        )
        token = service.create_email_verification_token(db, user.id)
        stored_token = db.query(EmailVerificationToken).one()
        stored_token.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()

        with pytest.raises(HTTPException) as error:
            service.verify_email(db, token)

        assert error.value.status_code == 400
        assert db.get(User, user.id).email_verified is False


def test_legacy_user_without_email_keeps_login_but_cannot_reset_by_email(
    db_session_factory,
):
    service = AuthService(UserRepository())
    password = "legacy-account-password"
    with db_session_factory() as db:
        user = User(
            username="legacy_without_email",
            hashed_password=hash_password(password),
            email=None,
        )
        db.add(user)
        db.commit()

        token = service.authenticate(db, user.username, password)

        assert token.access_token
        assert service.request_password_reset(db, user.username) == ""
