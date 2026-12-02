from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.api.dependencies import AuthContext, get_current_auth_context
from app.core.config import settings
from app.core.rate_limiter import (
    login_rate_limiter,
    registration_rate_limiter,
)
from app.db.session import get_db
from app.models.auth_session import AuthSession
from app.models.user import User
from app.repositories.user import UserRepository
from app.schemas.auth import RefreshRequest, SessionRead, Token, UserCreate, UserRead
from app.services.auth import AuthService

router = APIRouter()
auth_service = AuthService(UserRepository())


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/register", response_model=UserRead, status_code=201)
def register(
    user: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    if not settings.ALLOW_PUBLIC_REGISTRATION:
        raise HTTPException(status_code=403, detail="Public registration is disabled")

    registration_rate_limiter.check(
        f"register:{_client_ip(request)}",
        limit=5,
        window_seconds=3600,
    )
    return auth_service.register(db, user)


@router.post("/login", response_model=Token)
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> Token:
    client_ip = _client_ip(request)
    login_rate_limiter.check(
        f"login:ip:{client_ip}",
        limit=10,
        window_seconds=300,
    )
    login_rate_limiter.check(
        f"login:user:{form_data.username.strip().casefold()}",
        limit=10,
        window_seconds=300,
    )

    access_token = auth_service.authenticate(
        db,
        form_data.username,
        form_data.password,
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    return access_token


@router.post("/refresh", response_model=Token)
def refresh(
    credentials: RefreshRequest,
    db: Session = Depends(get_db),
) -> Token:
    return auth_service.refresh(db, credentials.refresh_token)


@router.post("/logout", status_code=204)
def logout(
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    auth_service.revoke_session(db, context.auth_session)
    return Response(status_code=204)


@router.post("/logout-all", status_code=204)
def logout_all(
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    auth_service.revoke_all_sessions(db, context.user.id)
    return Response(status_code=204)


@router.get("/sessions", response_model=list[SessionRead])
def list_sessions(
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> list[SessionRead]:
    now = datetime.now(timezone.utc)
    sessions = (
        db.query(AuthSession)
        .filter(
            AuthSession.user_id == context.user.id,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now,
        )
        .order_by(AuthSession.created_at.desc())
        .all()
    )
    return [
        SessionRead(
            id=session.id,
            current=session.id == context.auth_session.id,
            created_at=session.created_at.isoformat(),
            last_used_at=session.last_used_at.isoformat(),
            expires_at=session.expires_at.isoformat(),
            client_ip=session.client_ip,
            user_agent=session.user_agent,
        )
        for session in sessions
    ]


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(
    session_id: str,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    auth_session = db.query(AuthSession).filter(
        AuthSession.id == session_id,
        AuthSession.user_id == context.user.id,
    ).first()
    if auth_session is not None:
        auth_service.revoke_session(db, auth_session)
    return Response(status_code=204)
