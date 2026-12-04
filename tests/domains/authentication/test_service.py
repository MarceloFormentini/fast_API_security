from unittest.mock import Mock

import bcrypt
import pytest
from fastapi import HTTPException

from app.domains.authentication.models import AuthSession, RefreshToken
from app.domains.authentication.schemas import Token, UserCreate
from app.domains.users.models import User
from app.infrastructure.repositories.users import UserRepository
from app.core.security import hash_refresh_token
from app.domains.authentication.service import AuthService


def test_auth_service_registers_and_authenticates(db_session_factory):
    service = AuthService(UserRepository())
    with db_session_factory() as db:
        user = service.register(
            db,
            UserCreate(username="service_user", password="service-password"),
        )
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
                UserCreate(username="service_user", password="another-password"),
            )
        assert error.value.status_code == 409


def test_auth_service_rolls_back_duplicate_insert_race(db_session_factory, monkeypatch):
    repository = UserRepository()
    service = AuthService(repository)
    with db_session_factory() as db:
        service.register(
            db,
            UserCreate(username="race_user", password="race-user-password"),
        )
        monkeypatch.setattr(
            repository,
            "get_by_username",
            Mock(return_value=None),
        )

        with pytest.raises(HTTPException) as error:
            service.register(
                db,
                UserCreate(username="race_user", password="race-user-password"),
            )

        assert error.value.status_code == 409
        assert db.is_active


def test_auth_service_rejects_invalid_password_for_existing_user(db_session_factory):
    service = AuthService(UserRepository())
    with db_session_factory() as db:
        service.register(
            db,
            UserCreate(username="known_user", password="known-user-password"),
        )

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
            UserCreate(username="legacy_user", password=password),
        )
        user.hashed_password = legacy_hash
        db.commit()
        user_id = user.id

        token = service.authenticate(db, "legacy_user", password)

        assert token.access_token
        upgraded_user = db.get(User, user_id)
        assert upgraded_user.hashed_password.startswith("$argon2id$")
        assert upgraded_user.hashed_password != legacy_hash
