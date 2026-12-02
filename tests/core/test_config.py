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


@pytest.mark.parametrize("minutes", [0, -1, 1441])
def test_invalid_token_lifetimes_are_rejected(minutes):
    with pytest.raises(ValidationError):
        Settings(
            SECRET_KEY="a" * 40,
            ACCESS_TOKEN_EXPIRE_MINUTES=minutes,
            _env_file=None,
        )
