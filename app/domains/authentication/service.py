import logging
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import delete, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.domains.authorization.service import (
    assign_role,
    ensure_default_authorization,
)
from app.core.config import settings
from app.core.mfa import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    totp_provisioning_uri,
    verify_totp_code,
)
from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_dummy_password_hash,
    hash_refresh_token,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from app.domains.authentication.models import (
    AuthSession,
    EmailVerificationToken,
    MFARecoveryCode,
    PasswordResetToken,
    RefreshToken,
)
from app.domains.users.models import User
from app.domains.authentication.schemas import Token, UserCreate
from app.domains.authentication.email_validation import validate_registration_email
from app.infrastructure.repositories.users import UserRepository

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _is_expired(expires_at: datetime, now: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= now


class AuthService:
    def __init__(self, repository: UserRepository) -> None:
        self.repository = repository

    def change_password(
        self,
        db: Session,
        user: User,
        current_password: str,
        new_password: str,
        mfa_code: str | None = None,
    ) -> None:
        if not verify_password(current_password, user.hashed_password):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if user.mfa_enabled:
            self._consume_mfa_code(db, user, mfa_code)

        self.repository.update_password_hash(db, user, hash_password(new_password))
        db.execute(
            delete(PasswordResetToken).where(PasswordResetToken.user_id == user.id)
        )
        self.revoke_all_sessions(db, user.id)

    def request_password_reset(
        self,
        db: Session,
        username: str,
    ) -> str:
        normalized_username = username.strip().casefold()
        user = self.repository.get_by_username(db, normalized_username)
        if (
            user is None
            or not user.is_active
            or not user.email_verified
            or user.email is None
        ):
            return ""

        now = _utc_now()
        raw_token = create_refresh_token()
        db.execute(
            delete(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                or_(
                    PasswordResetToken.consumed_at.is_not(None),
                    PasswordResetToken.expires_at <= now,
                ),
            )
        )
        db.execute(
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.consumed_at.is_(None),
            )
            .values(consumed_at=now)
        )
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_refresh_token(raw_token),
                created_at=now,
                expires_at=now
                + timedelta(minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES),
            )
        )
        db.commit()
        return raw_token

    def request_email_verification(self, db: Session, email: str) -> str:
        user = self.repository.get_by_email(db, email.casefold())
        if user is None or user.email_verified:
            return ""
        return self.create_email_verification_token(db, user.id)

    def create_email_verification_token(self, db: Session, user_id: int) -> str:
        user = self.repository.get_by_id(db, user_id)
        if user is None or user.email is None or user.email_verified:
            return ""

        now = _utc_now()
        raw_token = create_refresh_token()
        db.execute(
            delete(EmailVerificationToken).where(
                EmailVerificationToken.user_id == user_id,
            )
        )
        db.add(
            EmailVerificationToken(
                user_id=user_id,
                token_hash=hash_refresh_token(raw_token),
                created_at=now,
                expires_at=now
                + timedelta(hours=settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS),
            )
        )
        db.commit()
        return raw_token

    def verify_email(self, db: Session, raw_token: str) -> None:
        now = _utc_now()
        verification_token = db.scalar(
            select(EmailVerificationToken).where(
                EmailVerificationToken.token_hash == hash_refresh_token(raw_token),
            )
        )
        if (
            verification_token is None
            or verification_token.consumed_at is not None
            or _is_expired(verification_token.expires_at, now)
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired email verification token",
            )

        user = self.repository.get_by_id(db, verification_token.user_id)
        if user is None or user.email is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired email verification token",
            )
        user.email_verified = True
        verification_token.consumed_at = now
        db.execute(
            delete(EmailVerificationToken).where(
                EmailVerificationToken.user_id == user.id,
            )
        )
        db.commit()

    def confirm_password_reset(
        self,
        db: Session,
        raw_token: str,
        new_password: str,
    ) -> None:
        now = _utc_now()
        reset_token = db.scalar(
            select(PasswordResetToken).where(
                PasswordResetToken.token_hash == hash_refresh_token(raw_token),
            )
        )
        if (
            reset_token is None
            or reset_token.consumed_at is not None
            or _is_expired(reset_token.expires_at, now)
        ):
            raise HTTPException(status_code=400, detail="Invalid or expired reset token")

        user = self.repository.get_by_id(db, reset_token.user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=400, detail="Invalid or expired reset token")

        reset_token.consumed_at = now
        self.repository.update_password_hash(db, user, hash_password(new_password))
        db.execute(
            delete(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
            )
        )
        self.revoke_all_sessions(db, user.id)

    def register(self, db: Session, user_data: UserCreate) -> User:
        if settings.ADMIN_USERNAME and user_data.username.casefold() == settings.ADMIN_USERNAME:
            raise HTTPException(
                status_code=403,
                detail="This username is reserved",
            )

        if self.repository.get_by_username(db, user_data.username):
            raise HTTPException(status_code=409, detail="Username already registered")
        validated_email = validate_registration_email(str(user_data.email))
        if self.repository.get_by_email(db, validated_email):
            raise HTTPException(status_code=409, detail="Email already registered")

        try:
            user = self.repository.create(
                db,
                username=user_data.username,
                email=validated_email,
                password=user_data.password,
            )
            db.commit()
            db.refresh(user)
            return user
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Username or email already registered",
            ) from exc

    def authenticate(
        self,
        db: Session,
        username: str,
        password: str,
        client_ip: str | None = None,
        user_agent: str | None = None,
        mfa_code: str | None = None,
    ) -> Token:
        normalized_username = username.strip().casefold()
        user = self.repository.get_by_username(db, normalized_username)
        password_hash = (
            user.hashed_password if user is not None else get_dummy_password_hash()
        )
        password_is_valid = verify_password(password, password_hash)

        if user is None or not user.is_active or not password_is_valid:
            logger.warning("Authentication failed")
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if user.email is not None and not user.email_verified:
            raise HTTPException(status_code=403, detail="Email verification required")

        if user.mfa_enabled:
            self._consume_mfa_code(db, user, mfa_code)

        if password_needs_rehash(password_hash):
            self.repository.update_password_hash(db, user, hash_password(password))

        configured_admin = settings.ADMIN_USERNAME
        if configured_admin and user.username.casefold() == configured_admin:
            roles = ensure_default_authorization(db)
            assign_role(db, user.id, roles["admin"].id)

        now = _utc_now()
        expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        session_id = str(uuid.uuid4())
        raw_refresh_token = create_refresh_token()
        db.add(
            AuthSession(
                id=session_id,
                user_id=user.id,
                created_at=now,
                last_used_at=now,
                expires_at=expires_at,
                client_ip=client_ip,
                user_agent=user_agent[:512] if user_agent else None,
            )
        )
        db.add(
            RefreshToken(
                session_id=session_id,
                token_hash=hash_refresh_token(raw_refresh_token),
                created_at=now,
                expires_at=expires_at,
            )
        )
        db.commit()
        return self._token_response(user.id, session_id, raw_refresh_token)

    def setup_mfa(self, db: Session, user: User, password: str) -> tuple[str, str]:
        if not verify_password(password, user.hashed_password):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if user.mfa_enabled:
            raise HTTPException(status_code=409, detail="MFA is already enabled")

        secret = generate_totp_secret()
        user.mfa_secret = encrypt_totp_secret(secret)
        user.mfa_last_counter = None
        db.commit()
        return secret, totp_provisioning_uri(secret, user.username)

    def enable_mfa(self, db: Session, user: User, code: str) -> list[str]:
        if user.mfa_enabled:
            raise HTTPException(status_code=409, detail="MFA is already enabled")
        if user.mfa_secret is None:
            raise HTTPException(status_code=409, detail="Start MFA setup first")

        secret = decrypt_totp_secret(user.mfa_secret)
        counter = verify_totp_code(secret, code)
        if counter is None:
            raise HTTPException(status_code=400, detail="Invalid MFA code")

        recovery_codes = generate_recovery_codes()
        db.execute(
            delete(MFARecoveryCode).where(MFARecoveryCode.user_id == user.id)
        )
        user.mfa_enabled = True
        user.mfa_last_counter = counter
        for recovery_code in recovery_codes:
            code_hash = hash_recovery_code(recovery_code)
            if code_hash is None:
                raise RuntimeError("Generated an invalid MFA recovery code")
            db.add(
                MFARecoveryCode(
                    user_id=user.id,
                    code_hash=code_hash,
                    created_at=_utc_now(),
                )
            )
        db.commit()
        return recovery_codes

    def disable_mfa(
        self,
        db: Session,
        user: User,
        password: str,
        code: str,
    ) -> None:
        if not verify_password(password, user.hashed_password):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if not user.mfa_enabled:
            raise HTTPException(status_code=409, detail="MFA is not enabled")

        self._consume_mfa_code(db, user, code)
        user.mfa_enabled = False
        user.mfa_secret = None
        user.mfa_last_counter = None
        db.execute(
            delete(MFARecoveryCode).where(MFARecoveryCode.user_id == user.id)
        )
        db.commit()

    def refresh(self, db: Session, raw_token: str) -> Token:
        now = _utc_now()
        refresh_token = (
            db.scalar(
                select(RefreshToken).where(
                    RefreshToken.token_hash == hash_refresh_token(raw_token)
                )
            )
        )
        if refresh_token is None:
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

        auth_session = db.get(AuthSession, refresh_token.session_id)
        if refresh_token.consumed_at is not None:
            if auth_session is not None and auth_session.revoked_at is None:
                auth_session.revoked_at = now
                db.commit()
            logger.warning("Consumed refresh token reuse detected")
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

        user = self.repository.get_by_id(db, auth_session.user_id) if auth_session else None
        if (
            auth_session is None
            or auth_session.revoked_at is not None
            or _is_expired(auth_session.expires_at, now)
            or _is_expired(refresh_token.expires_at, now)
            or user is None
            or not user.is_active
        ):
            if auth_session is not None and auth_session.revoked_at is None:
                auth_session.revoked_at = now
                db.commit()
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

        consumed = db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.id == refresh_token.id,
                RefreshToken.consumed_at.is_(None),
            )
            .values(consumed_at=now)
        )
        if consumed.rowcount != 1:
            auth_session.revoked_at = now
            db.commit()
            logger.warning("Concurrent refresh token reuse detected")
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

        next_raw_token = create_refresh_token()
        auth_session.last_used_at = now
        db.add(
            RefreshToken(
                session_id=auth_session.id,
                token_hash=hash_refresh_token(next_raw_token),
                created_at=now,
                expires_at=auth_session.expires_at,
            )
        )
        db.commit()
        return self._token_response(user.id, auth_session.id, next_raw_token)

    def revoke_session(self, db: Session, auth_session: AuthSession) -> None:
        if auth_session.revoked_at is None:
            auth_session.revoked_at = _utc_now()
            db.commit()

    def revoke_all_sessions(self, db: Session, user_id: int) -> None:
        db.execute(
            update(AuthSession)
            .where(
                AuthSession.user_id == user_id,
                AuthSession.revoked_at.is_(None),
            )
            .values(revoked_at=_utc_now())
        )
        db.commit()

    @staticmethod
    def _consume_mfa_code(db: Session, user: User, code: str | None) -> None:
        if code is None or not code:
            raise HTTPException(status_code=401, detail="MFA code required")

        if len(code) == 6 and code.isdigit():
            if user.mfa_secret is None:
                raise RuntimeError("MFA is enabled without a stored TOTP secret")
            secret = decrypt_totp_secret(user.mfa_secret)
            counter = verify_totp_code(secret, code)
            if counter is None:
                raise HTTPException(status_code=401, detail="Invalid MFA code")

            updated = db.execute(
                update(User)
                .where(
                    User.id == user.id,
                    or_(
                        User.mfa_last_counter.is_(None),
                        User.mfa_last_counter < counter,
                    ),
                )
                .values(mfa_last_counter=counter)
                .execution_options(synchronize_session=False)
            )
            if updated.rowcount != 1:
                raise HTTPException(status_code=401, detail="Invalid MFA code")
            user.mfa_last_counter = counter
            return

        code_hash = hash_recovery_code(code)
        if code_hash is None:
            raise HTTPException(status_code=401, detail="Invalid MFA code")
        consumed = db.execute(
            delete(MFARecoveryCode).where(
                MFARecoveryCode.user_id == user.id,
                MFARecoveryCode.code_hash == code_hash,
            )
        )
        if consumed.rowcount != 1:
            raise HTTPException(status_code=401, detail="Invalid MFA code")

    @staticmethod
    def _token_response(user_id: int, session_id: str, refresh_token: str) -> Token:
        return Token(
            access_token=create_access_token(user_id, session_id),
            refresh_token=refresh_token,
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        )
