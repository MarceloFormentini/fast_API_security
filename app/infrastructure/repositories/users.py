from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domains.authorization.service import ensure_default_authorization
from app.domains.authorization.models import Role
from app.core.security import hash_password
from app.domains.users.models import User


class UserRepository:
    def get_by_username(self, db: Session, username: str) -> User | None:
        return db.scalar(select(User).where(User.username == username))

    def get_by_id(self, db: Session, user_id: int) -> User | None:
        return db.get(User, user_id)

    def get_by_email(self, db: Session, email: str) -> User | None:
        return db.scalar(select(User).where(User.email == email))

    def update_password_hash(
        self,
        db: Session,
        user: User,
        password_hash: str,
    ) -> None:
        user.hashed_password = password_hash

    def create(
        self,
        db: Session,
        username: str,
        password: str,
        role_names: list[str] | None = None,
        email: str | None = None,
    ) -> User:
        ensure_default_authorization(db)
        user = User(
            username=username,
            email=email,
            hashed_password=hash_password(password),
        )
        db.add(user)
        db.flush()
        roles = db.scalars(
            select(Role).where(Role.name.in_(role_names or ["user"]))
        ).all()
        if len(roles) != len(set(role_names or ["user"])):
            raise LookupError("A requested role does not exist")
        user.roles.extend(roles)
        return user
