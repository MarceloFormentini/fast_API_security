import logging

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import (
    create_access_token,
    get_dummy_password_hash,
    verify_password,
)
from app.models.user import User
from app.repositories.user import UserRepository
from app.schemas.auth import UserCreate

logger = logging.getLogger(__name__)


class AuthService:
    def __init__(self, repository: UserRepository) -> None:
        self.repository = repository

    def register(self, db: Session, user_data: UserCreate) -> User:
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

    def authenticate(self, db: Session, username: str, password: str) -> str:
        normalized_username = username.strip().casefold()
        user = self.repository.get_by_username(db, normalized_username)
        password_hash = (
            user.hashed_password if user is not None else get_dummy_password_hash()
        )
        password_is_valid = verify_password(password, password_hash)

        if user is None or not user.is_active or not password_is_valid:
            logger.warning("Authentication failed")
            raise HTTPException(status_code=401, detail="Invalid credentials")

        return create_access_token(user.id)
