import logging
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.authorization import assign_role, ensure_default_authorization
from app.core.config import settings
from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_dummy_password_hash,
    hash_refresh_token,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from app.models.auth_session import AuthSession, RefreshToken
from app.models.user import User
from app.repositories.user import UserRepository
from app.schemas.auth import Token, UserCreate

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

    def register(self, db: Session, user_data: UserCreate) -> User:
        if settings.ADMIN_USERNAME and user_data.username.casefold() == settings.ADMIN_USERNAME:
            raise HTTPException(
                status_code=403,
                detail="This username is reserved",
            )

        if self.repository.get_by_username(db, user_data.username):
            raise HTTPException(status_code=409, detail="Username already registered")

        try:
            return self.repository.create(
                db,
                username=user_data.username,
                password=user_data.password,
            )
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Username already registered",
            ) from exc

    def authenticate(
        self,
        db: Session,
        username: str,
        password: str,
        client_ip: str | None = None,
        user_agent: str | None = None,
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

    def refresh(self, db: Session, raw_token: str) -> Token:
        now = _utc_now()
        refresh_token = (
            db.query(RefreshToken)
            .filter(RefreshToken.token_hash == hash_refresh_token(raw_token))
            .first()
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
        db.query(AuthSession).filter(
            AuthSession.user_id == user_id,
            AuthSession.revoked_at.is_(None),
        ).update({"revoked_at": _utc_now()}, synchronize_session=False)
        db.commit()

    @staticmethod
    def _token_response(user_id: int, session_id: str, refresh_token: str) -> Token:
        return Token(
            access_token=create_access_token(user_id, session_id),
            refresh_token=refresh_token,
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        )
