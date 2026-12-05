import os
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.core.rate_limiter import (
    login_rate_limiter,
    mfa_rate_limiter,
    password_spray_rate_limiter,
    password_reset_rate_limiter,
    email_verification_rate_limiter,
    refresh_rate_limiter,
    registration_rate_limiter,
)
from app.core.config import settings
from app.api.v1 import auth as auth_routes
from app.domains.authentication import service as auth_service_module
from app.infrastructure.database.session import Base, get_db
from app.main import app


@pytest.fixture()
def postgres_engine():
    database_url = os.getenv("POSTGRES_TEST_DATABASE_URL")
    if not database_url:
        pytest.fail("Set POSTGRES_TEST_DATABASE_URL to run tests against PostgreSQL")

    url = make_url(database_url)
    if url.get_backend_name() != "postgresql" or not (
        url.database and url.database.endswith("_test")
    ):
        pytest.fail(
            "POSTGRES_TEST_DATABASE_URL must point to a PostgreSQL database "
            "whose name ends with '_test'"
        )
    if url.drivername != "postgresql+psycopg":
        url = url.set(drivername="postgresql+psycopg")

    admin_engine = create_engine(url, pool_pre_ping=True)
    schema = f"test_{uuid4().hex}"
    quoted_schema = admin_engine.dialect.identifier_preparer.quote(schema)
    with admin_engine.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {quoted_schema}"))

    connection_options = url.query.get("options", "")
    if isinstance(connection_options, tuple):
        connection_options = " ".join(connection_options)
    connection_options = f"{connection_options} -c search_path={schema}".strip()
    isolated_url = url.update_query_dict({"options": connection_options})
    engine = create_engine(isolated_url, pool_pre_ping=True)
    try:
        yield engine
    finally:
        engine.dispose()
        try:
            with admin_engine.begin() as connection:
                connection.execute(text(f"DROP SCHEMA {quoted_schema} CASCADE"))
        finally:
            admin_engine.dispose()


@pytest.fixture()
def db_session_factory(postgres_engine):
    Base.metadata.create_all(bind=postgres_engine)
    testing_session_local = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=postgres_engine,
    )
    try:
        yield testing_session_local
    finally:
        Base.metadata.drop_all(bind=postgres_engine)


@pytest.fixture()
def email_outbox(monkeypatch):
    outbox = {"verification": [], "reset": []}
    monkeypatch.setattr(
        auth_routes.email_notifier,
        "send_email_verification",
        lambda recipient, token: outbox["verification"].append((recipient, token)),
    )
    monkeypatch.setattr(
        auth_routes.email_notifier,
        "send_password_reset",
        lambda recipient, token: outbox["reset"].append((recipient, token)),
    )
    monkeypatch.setattr(auth_routes.email_notifier, "check_connection", lambda: None)
    monkeypatch.setattr(
        auth_service_module,
        "validate_registration_email",
        lambda email: email.casefold(),
    )
    return outbox


@pytest.fixture()
def client(db_session_factory, email_outbox):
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
    email_verification_rate_limiter.clear()
    refresh_rate_limiter.clear()
    mfa_rate_limiter.clear()
    try:
        with TestClient(app) as test_client:
            test_client.email_outbox = email_outbox
            yield test_client
    finally:
        app.dependency_overrides.clear()
        settings.ALLOW_PUBLIC_REGISTRATION = registration_enabled
        registration_rate_limiter.clear()
        login_rate_limiter.clear()
        password_spray_rate_limiter.clear()
        password_reset_rate_limiter.clear()
        refresh_rate_limiter.clear()
        email_verification_rate_limiter.clear()
        mfa_rate_limiter.clear()


@pytest.fixture()
def auth_headers(client):
    from tests.helpers import register_user

    registration = register_user(client, "test_user")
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