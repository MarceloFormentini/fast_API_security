import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.rate_limiter import (
    login_rate_limiter,
    password_spray_rate_limiter,
    password_reset_rate_limiter,
    refresh_rate_limiter,
    registration_rate_limiter,
)
from app.core.config import settings
from app.infrastructure.database.session import Base, get_db
from app.main import app


@pytest.fixture()
def db_session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    testing_session_local = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )
    try:
        yield testing_session_local
    finally:
        engine.dispose()


@pytest.fixture()
def client(db_session_factory):
    registration_enabled = settings.ALLOW_PUBLIC_REGISTRATION
    settings.ALLOW_PUBLIC_REGISTRATION = True

    def override_get_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    registration_rate_limiter.clear()
    login_rate_limiter.clear()
    password_spray_rate_limiter.clear()
    password_reset_rate_limiter.clear()
    refresh_rate_limiter.clear()
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        settings.ALLOW_PUBLIC_REGISTRATION = registration_enabled
        registration_rate_limiter.clear()
        login_rate_limiter.clear()
        password_spray_rate_limiter.clear()
        password_reset_rate_limiter.clear()
        refresh_rate_limiter.clear()


@pytest.fixture()
def auth_headers(client):
    registration = client.post(
        "/register",
        json={"username": "test_user", "password": "a-strong-test-password"},
    )
    assert registration.status_code == 201

    login = client.post(
        "/login",
        data={
            "username": "test_user",
            "password": "a-strong-test-password",
        },
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}