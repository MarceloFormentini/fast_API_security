from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
import bcrypt
import jwt

from app.core.config import settings

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
_DUMMY_PASSWORD_HASH = _PASSWORD_HASHER.hash("not-a-real-user-password")
_PEPPERED_ARGON2_PREFIX = "$pepper$"


def _password_with_pepper(password: str) -> str:
    pepper = settings.PASSWORD_PEPPER
    if pepper is None:
        raise RuntimeError("PASSWORD_PEPPER is not configured")
    return hmac.new(
        pepper.get_secret_value().encode("utf-8"),
        password.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def hash_password(password: str) -> str:
    if len(password) > 128:
        raise ValueError("Password exceeds 128 characters")
    peppered_password = _password_with_pepper(password)
    return _PEPPERED_ARGON2_PREFIX + _PASSWORD_HASHER.hash(peppered_password)


def verify_password(password: str, password_hash: str) -> bool:
    if len(password) > 128:
        return False

    if password_hash.startswith(_PEPPERED_ARGON2_PREFIX):
        argon2_hash = password_hash[len(_PEPPERED_ARGON2_PREFIX):]
        try:
            peppered_password = _password_with_pepper(password)
        except RuntimeError:
            return False
        return _verify_argon2_hash(peppered_password, argon2_hash)

    if password_hash.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            password_matches = bcrypt.checkpw(
                password.encode("utf-8"),
                password_hash.encode("ascii"),
            )
        except (ValueError, TypeError, UnicodeEncodeError):
            password_matches = False
        _verify_argon2_hash(password, _DUMMY_PASSWORD_HASH)
        return password_matches

    return _verify_argon2_hash(password, password_hash)


def _verify_argon2_hash(password: str, password_hash: str) -> bool:
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (InvalidHashError, VerificationError, VerifyMismatchError, TypeError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    if password_hash.startswith(("$2a$", "$2b$", "$2y$")):
        return True
    if not password_hash.startswith(_PEPPERED_ARGON2_PREFIX):
        return True
    argon2_hash = password_hash[len(_PEPPERED_ARGON2_PREFIX):]
    try:
        return _PASSWORD_HASHER.check_needs_rehash(argon2_hash)
    except (InvalidHashError, VerificationError, TypeError):
        return True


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
