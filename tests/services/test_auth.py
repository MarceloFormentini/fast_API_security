from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from app.repositories.user import UserRepository
from app.schemas.auth import UserCreate
from app.services.auth import AuthService


def test_auth_service_registers_and_authenticates(db_session_factory):
    service = AuthService(UserRepository())
    with db_session_factory() as db:
        user = service.register(
            db,
            UserCreate(username="service_user", password="service-password"),
        )
        token = service.authenticate(db, "SERVICE_USER", "service-password")

        assert user.username == "service_user"
        assert isinstance(token, str)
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
