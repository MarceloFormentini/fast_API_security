import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_secret_key_is_required(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


@pytest.mark.parametrize("secret", ["short", "changeme123", "secret"])
def test_secret_shorter_than_32_bytes_is_rejected(secret):
    with pytest.raises(ValidationError):
        Settings(SECRET_KEY=secret, _env_file=None)


def test_valid_settings_parse_environment_and_secret():
    settings = Settings(
        SECRET_KEY="a" * 40,
        ENVIRONMENT="production",
        ALLOW_PUBLIC_REGISTRATION="true",
        ACCESS_TOKEN_EXPIRE_MINUTES="15",
        ADMIN_USERNAME="  Root_User ",
        _env_file=None,
    )

    assert settings.SECRET_KEY.get_secret_value() == "a" * 40
    assert settings.is_production
    assert settings.ALLOW_PUBLIC_REGISTRATION is True
    assert settings.ACCESS_TOKEN_EXPIRE_MINUTES == 15
    assert settings.ADMIN_USERNAME == "root_user"
    assert settings.SQLALCHEMY_DATABASE_URL.startswith("postgresql+psycopg://")


def test_mfa_encryption_key_must_be_at_least_32_bytes():
    with pytest.raises(ValidationError, match="MFA_ENCRYPTION_KEY"):
        Settings(
            SECRET_KEY="s" * 40,
            MFA_ENCRYPTION_KEY="too-short",
            _env_file=None,
        )


def test_jwt_keyring_requires_active_key_and_strong_keys():
    settings = Settings(
        JWT_KEYS={"active": "a" * 40, "previous": "b" * 40},
        JWT_ACTIVE_KEY_ID="active",
        _env_file=None,
    )

    assert settings.JWT_ACTIVE_KEY_ID == "active"
    assert set(settings.JWT_KEYS) == {"active", "previous"}


def test_jwt_keyring_rejects_missing_active_key():
    with pytest.raises(ValidationError, match="JWT_ACTIVE_KEY_ID must exist"):
        Settings(
            JWT_KEYS={"previous": "b" * 40},
            JWT_ACTIVE_KEY_ID="active",
            _env_file=None,
        )


def test_jwt_keyring_rejects_short_keys():
    with pytest.raises(ValidationError, match="at least 32 bytes"):
        Settings(
            JWT_KEYS={"active": "short"},
            JWT_ACTIVE_KEY_ID="active",
            _env_file=None,
        )


def test_jwt_requires_legacy_secret_or_keyring(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("JWT_KEYS", raising=False)

    with pytest.raises(ValidationError, match="Configure JWT_KEYS or SECRET_KEY"):
        Settings(_env_file=None)


def test_sqlite_database_urls_are_rejected():
    with pytest.raises(ValidationError, match="must use PostgreSQL"):
        Settings(
            SECRET_KEY="a" * 40,
            SQLALCHEMY_DATABASE_URL="sqlite:///./test.db",
            _env_file=None,
        )


@pytest.mark.parametrize(
    "database_url",
    [
        "postgresql://localhost/app",
        "postgresql+asyncpg://localhost/app",
    ],
)
def test_postgresql_database_urls_select_psycopg_driver(database_url):
    settings = Settings(
        SECRET_KEY="a" * 40,
        SQLALCHEMY_DATABASE_URL=database_url,
        _env_file=None,
    )

    assert settings.SQLALCHEMY_DATABASE_URL == (
        "postgresql+psycopg://localhost/app"
    )


@pytest.mark.parametrize("minutes", [0, -1, 1441])
def test_invalid_token_lifetimes_are_rejected(minutes):
    with pytest.raises(ValidationError):
        Settings(
            SECRET_KEY="a" * 40,
            ACCESS_TOKEN_EXPIRE_MINUTES=minutes,
            _env_file=None,
        )
