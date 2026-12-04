from sqlalchemy.orm import Session

from app.domains.authorization.service import ensure_default_authorization
from app.core.security import hash_password
from app.domains.authorization.models import Role, user_roles
from app.domains.users.models import User


class UserRepository:
    def get_by_username(self, db: Session, username: str) -> User | None:
        return db.query(User).filter(User.username == username).first()

    def get_by_id(self, db: Session, user_id: int) -> User | None:
        return db.get(User, user_id)

    def update_password_hash(
        self,
        db: Session,
        user: User,
        password_hash: str,
    ) -> None:
        user.hashed_password = password_hash
        db.commit()

    def create(
        self,
        db: Session,
        username: str,
        password: str,
        role_names: list[str] | None = None,
    ) -> User:
        ensure_default_authorization(db)
        user = User(
            username=username,
            hashed_password=hash_password(password),
        )
        db.add(user)
        db.flush()
        for role_name in role_names or ["user"]:
            role = db.query(Role).filter_by(name=role_name).one()
            db.execute(
                user_roles.insert().values(user_id=user.id, role_id=role.id)
            )
        db.commit()
        db.refresh(user)
        return user
