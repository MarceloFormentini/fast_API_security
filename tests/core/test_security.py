import pytest
import jwt
from pydantic import SecretStr

from app.core.config import settings
from app.core.security import create_access_token, hash_password, verify_password


def test_password_hash_is_not_plaintext_and_verifies():
    password = "correct horse battery staple"

    password_hash = hash_password(password)

    assert password_hash != password
    assert verify_password(password, password_hash)
    assert not verify_password("incorrect password", password_hash)


def test_password_longer_than_bcrypt_limit_is_rejected():
    with pytest.raises(ValueError, match="72 UTF-8 bytes"):
        hash_password("é" * 37)


def test_verify_password_rejects_long_password_and_malformed_hash():
    valid_hash = hash_password("valid-password")

    assert not verify_password("é" * 37, valid_hash)
    assert not verify_password("valid-password", "not-a-bcrypt-hash")


def test_access_token_uses_the_active_key_and_includes_key_id(monkeypatch):
    active_key = "a" * 40
    monkeypatch.setattr(
        settings,
        "JWT_KEYS",
        {
            "old": SecretStr("b" * 40),
            "active": SecretStr(active_key),
        },
    )
    monkeypatch.setattr(settings, "JWT_ACTIVE_KEY_ID", "active")

    token = create_access_token(user_id=7, session_id="session-id")

    assert jwt.get_unverified_header(token)["kid"] == "active"
    payload = jwt.decode(
        token,
        active_key,
        algorithms=["HS256"],
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
    )
    assert payload["sub"] == "7"
    assert payload["sid"] == "session-id"
