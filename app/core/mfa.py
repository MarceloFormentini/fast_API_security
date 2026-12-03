import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from urllib.parse import quote, urlencode

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings

_TOTP_PERIOD_SECONDS = 30
_TOTP_DIGITS = 6
_RECOVERY_CODE_COUNT = 10
_RECOVERY_CODE_PATTERN = re.compile(r"[A-F0-9]{20}")


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def generate_totp_code(secret: str, counter: int) -> str:
    key = _decode_totp_secret(secret)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**_TOTP_DIGITS)).zfill(_TOTP_DIGITS)


def verify_totp_code(
    secret: str,
    code: str,
    timestamp: int | None = None,
) -> int | None:
    if not re.fullmatch(r"\d{6}", code):
        return None

    current_counter = (int(time.time()) if timestamp is None else timestamp) // (
        _TOTP_PERIOD_SECONDS
    )
    for counter in (current_counter, current_counter - 1, current_counter + 1):
        if counter >= 0 and hmac.compare_digest(
            generate_totp_code(secret, counter),
            code,
        ):
            return counter
    return None


def encrypt_totp_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    try:
        return _fernet().decrypt(encrypted_secret.encode("ascii")).decode("ascii")
    except InvalidToken as exc:
        raise RuntimeError(
            "Unable to decrypt MFA secret; verify MFA_ENCRYPTION_KEY configuration"
        ) from exc


def totp_provisioning_uri(secret: str, username: str) -> str:
    issuer = "FastAPI Security"
    label = quote(f"{issuer}:{username}", safe="")
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": str(_TOTP_DIGITS),
            "period": str(_TOTP_PERIOD_SECONDS),
        }
    )
    return f"otpauth://totp/{label}?{query}"


def generate_recovery_codes() -> list[str]:
    return [
        "-".join(
            secrets.token_hex(10).upper()[index : index + 4]
            for index in range(0, 20, 4)
        )
        for _ in range(_RECOVERY_CODE_COUNT)
    ]


def hash_recovery_code(code: str) -> str | None:
    normalized_code = code.replace("-", "").replace(" ", "").upper()
    if not _RECOVERY_CODE_PATTERN.fullmatch(normalized_code):
        return None
    return hashlib.sha256(normalized_code.encode("ascii")).hexdigest()


def _decode_totp_secret(secret: str) -> bytes:
    padded_secret = secret + "=" * (-len(secret) % 8)
    return base64.b32decode(padded_secret, casefold=True)


def _fernet() -> Fernet:
    if settings.MFA_ENCRYPTION_KEY is not None:
        key_material = settings.MFA_ENCRYPTION_KEY.get_secret_value()
    elif settings.SECRET_KEY is not None:
        key_material = settings.SECRET_KEY.get_secret_value()
    elif settings.JWT_KEYS:
        key_material = settings.JWT_KEYS[settings.JWT_ACTIVE_KEY_ID].get_secret_value()
    else:
        raise RuntimeError("No key is configured to encrypt MFA secrets")

    derived_key = hashlib.sha256(
        b"fast-api-security:mfa-encryption:v1:" + key_material.encode("utf-8")
    ).digest()
    return Fernet(base64.urlsafe_b64encode(derived_key))
