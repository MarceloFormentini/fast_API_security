import jwt
from pydantic import SecretStr

from app.core.config import settings
from app.core.security import (
    create_access_token,
    hash_password,
    password_needs_rehash,
    verify_password,
)


def test_password_hash_is_not_plaintext_and_verifies():
    password = "correct horse battery staple"

    password_hash = hash_password(password)

    assert password_hash != password
    assert password_hash.startswith("$pepper$$argon2id$")
    assert verify_password(password, password_hash)
    assert not verify_password("incorrect password", password_hash)


def test_password_hashes_use_unique_salts(monkeypatch):
    pepper = "p" * 40
    monkeypatch.setattr(settings, "PASSWORD_PEPPER", SecretStr(pepper))

    first_hash = hash_password("same-password")
    second_hash = hash_password("same-password")

    assert first_hash != second_hash
    assert verify_password("same-password", first_hash)
    assert verify_password("same-password", second_hash)


def test_password_hash_verification_is_bound_to_pepper(monkeypatch):
    monkeypatch.setattr(settings, "PASSWORD_PEPPER", SecretStr("p" * 40))
    password_hash = hash_password("peppered-password")

    monkeypatch.setattr(settings, "PASSWORD_PEPPER", SecretStr("q" * 40))

    assert not verify_password("peppered-password", password_hash)


def test_argon2id_accepts_passwords_longer_than_bcrypt_limit():
    password = "é" * 37

    password_hash = hash_password(password)

    assert verify_password(password, password_hash)


def test_verify_password_rejects_long_password_and_malformed_hash():
    valid_hash = hash_password("valid-password")

    assert not verify_password("valid-password", "not-a-bcrypt-hash")
    assert not verify_password("wrong-password", valid_hash)
    assert not verify_password("x" * 129, valid_hash)


def test_bcrypt_hashes_verify_but_are_marked_for_upgrade():
    import bcrypt

    password = "legacy-password"
    legacy_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=4),
    ).decode("ascii")

    assert verify_password(password, legacy_hash)
    assert not verify_password("incorrect-password", legacy_hash)
    assert password_needs_rehash(legacy_hash)


def test_current_argon2id_hash_does_not_need_rehash():
    password_hash = hash_password("current-password")

    assert not password_needs_rehash(password_hash)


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
