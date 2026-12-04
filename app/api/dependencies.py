from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_access_token_verification_key
from app.domains.authentication.models import AuthSession
from app.domains.authorization.models import (
    Permission,
    Role,
    role_permissions,
    user_roles,
)
from app.domains.users.models import User
from app.infrastructure.database.session import get_db
from app.infrastructure.repositories.users import UserRepository

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")
user_repository = UserRepository()


@dataclass(frozen=True)
class AuthContext:
    user: User
    auth_session: AuthSession


def get_current_auth_context(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> AuthContext:
    credentials_error = HTTPException(
        status_code=401,
        detail="Invalid or expired credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        header = jwt.get_unverified_header(token)
        verification_key = get_access_token_verification_key(header.get("kid"))
        payload = jwt.decode(
            token,
            verification_key,
            algorithms=["HS256"],
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={"require": ["exp", "iat", "iss", "sub", "aud", "sid"]},
        )
        user_id = int(payload["sub"])
        session_id = str(payload["sid"])
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as exc:
        raise credentials_error from exc

    user = user_repository.get_by_id(db, user_id)
    if user is None or not user.is_active:
        raise credentials_error

    auth_session = db.get(AuthSession, session_id)
    if (
        auth_session is None
        or auth_session.user_id != user.id
        or auth_session.revoked_at is not None
        or _session_expired(auth_session.expires_at)
    ):
        raise credentials_error

    return AuthContext(user=user, auth_session=auth_session)


def get_current_user(
    context: AuthContext = Depends(get_current_auth_context),
) -> User:
    return context.user


def require_permission(permission_name: str):
    def permission_dependency(
        context: AuthContext = Depends(get_current_auth_context),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        has_permission = (
            select(Permission.id)
            .join(
                role_permissions,
                role_permissions.c.permission_id == Permission.id,
            )
            .join(Role, Role.id == role_permissions.c.role_id)
            .join(user_roles, user_roles.c.role_id == Role.id)
            .where(
                user_roles.c.user_id == context.user.id,
                Permission.name == permission_name,
            )
        )
        if db.scalar(has_permission.limit(1)) is None:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return context

    return permission_dependency


def _session_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= datetime.now(timezone.utc)
