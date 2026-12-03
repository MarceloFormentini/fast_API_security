from urllib.parse import parse_qs, urlparse

import pytest
from pydantic import SecretStr

from app.core.config import settings
from app.core.mfa import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_code,
    generate_totp_secret,
    hash_recovery_code,
    totp_provisioning_uri,
    verify_totp_code,
)


def test_totp_matches_rfc_6238_sha1_six_digit_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    assert generate_totp_code(secret, counter=1) == "287082"
    assert verify_totp_code(secret, "287082", timestamp=59) == 1


def test_totp_accepts_adjacent_window_and_rejects_malformed_or_wrong_codes():
    secret = generate_totp_secret()
    current_counter = 100

    assert verify_totp_code(
        secret,
        generate_totp_code(secret, current_counter + 1),
        timestamp=current_counter * 30,
    ) == current_counter + 1
    assert verify_totp_code(secret, "12345", timestamp=current_counter * 30) is None
    assert verify_totp_code(secret, "abcdef", timestamp=current_counter * 30) is None


def test_totp_secret_is_encrypted_and_decryption_fails_with_wrong_key(monkeypatch):
    secret = generate_totp_secret()
    monkeypatch.setattr(settings, "MFA_ENCRYPTION_KEY", None)
    encrypted_secret = encrypt_totp_secret(secret)

    assert encrypted_secret != secret
    assert decrypt_totp_secret(encrypted_secret) == secret

    monkeypatch.setattr(
        settings,
        "MFA_ENCRYPTION_KEY",
        SecretStr("dedicated-mfa-key-" * 3),
    )
    dedicated_key_ciphertext = encrypt_totp_secret(secret)
    assert decrypt_totp_secret(dedicated_key_ciphertext) == secret

    monkeypatch.setattr(
        settings,
        "MFA_ENCRYPTION_KEY",
        SecretStr("different-key-" * 3),
    )
    with pytest.raises(RuntimeError, match="verify MFA_ENCRYPTION_KEY"):
        decrypt_totp_secret(encrypted_secret)


def test_mfa_encryption_falls_back_to_jwt_key_and_requires_a_key(monkeypatch):
    monkeypatch.setattr(settings, "MFA_ENCRYPTION_KEY", None)
    monkeypatch.setattr(settings, "SECRET_KEY", None)
    monkeypatch.setattr(
        settings,
        "JWT_KEYS",
        {"active": SecretStr("jwt-mfa-fallback-key-" * 2)},
    )
    monkeypatch.setattr(settings, "JWT_ACTIVE_KEY_ID", "active")

    encrypted_secret = encrypt_totp_secret("A" * 32)
    assert decrypt_totp_secret(encrypted_secret) == "A" * 32

    monkeypatch.setattr(settings, "JWT_KEYS", {})
    with pytest.raises(RuntimeError, match="No key is configured"):
        encrypt_totp_secret("A" * 32)


def test_totp_provisioning_uri_contains_authenticator_parameters():
    uri = totp_provisioning_uri("ABCD1234", "test_user")
    parsed_uri = urlparse(uri)
    query = parse_qs(parsed_uri.query)

    assert parsed_uri.scheme == "otpauth"
    assert parsed_uri.netloc == "totp"
    assert query == {
        "secret": ["ABCD1234"],
        "issuer": ["FastAPI Security"],
        "algorithm": ["SHA1"],
        "digits": ["6"],
        "period": ["30"],
    }


def test_recovery_codes_are_unique_and_hashed_without_formatting():
    recovery_codes = generate_recovery_codes()

    assert len(recovery_codes) == 10
    assert len(set(recovery_codes)) == 10
    assert all(len(code) == 24 for code in recovery_codes)
    assert hash_recovery_code(recovery_codes[0]) == hash_recovery_code(
        recovery_codes[0].replace("-", "").lower()
    )
    assert hash_recovery_code("not-a-recovery-code") is None
