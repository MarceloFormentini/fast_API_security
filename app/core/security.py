from datetime import datetime, timedelta, timezone
import hashlib
import secrets

import bcrypt
import jwt

from app.core.config import settings

_BCRYPT_ROUNDS = 12
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(
    b"not-a-real-user-password",
    bcrypt.gensalt(rounds=_BCRYPT_ROUNDS),
).decode("ascii")


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("bcrypt passwords cannot exceed 72 UTF-8 bytes")
    return bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt(rounds=_BCRYPT_ROUNDS),
    ).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        return False
    try:
        return bcrypt.checkpw(password_bytes, password_hash.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        return False


def get_dummy_password_hash() -> str:
    return _DUMMY_PASSWORD_HASH


def create_access_token(user_id: int, session_id: str) -> str:
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "sid": session_id,
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "iat": now,
        "exp": expires_at,
    }
    if settings.JWT_KEYS:
        signing_key = settings.JWT_KEYS[settings.JWT_ACTIVE_KEY_ID].get_secret_value()
    elif settings.SECRET_KEY is not None:
        signing_key = settings.SECRET_KEY.get_secret_value()
    else:
        raise RuntimeError("No JWT signing key is configured")
    return jwt.encode(
        payload,
        signing_key,
        algorithm="HS256",
        headers={"kid": settings.JWT_ACTIVE_KEY_ID},
    )


def get_access_token_verification_key(key_id: object) -> str:
    if isinstance(key_id, str):
        if settings.JWT_KEYS:
            key = settings.JWT_KEYS.get(key_id)
        elif key_id == settings.JWT_ACTIVE_KEY_ID:
            key = settings.SECRET_KEY
        else:
            key = None
        if key is not None:
            return key.get_secret_value()
    elif key_id is None and settings.JWT_ACCEPT_LEGACY_TOKENS:
        if settings.SECRET_KEY is not None:
            return settings.SECRET_KEY.get_secret_value()

    raise jwt.InvalidTokenError("Unknown or missing JWT key ID")


def create_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
