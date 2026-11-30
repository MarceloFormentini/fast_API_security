from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rate_limiter import (
    login_rate_limiter,
    registration_rate_limiter,
)
from app.db.session import get_db
from app.models.user import User
from app.repositories.user import UserRepository
from app.schemas.auth import Token, UserCreate, UserRead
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
    )
    return Token(access_token=access_token)
