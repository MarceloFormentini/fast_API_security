import pytest

from app.core.security import hash_password, verify_password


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
