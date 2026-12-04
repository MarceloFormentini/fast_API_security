from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.domains.authorization.models import Role, user_roles
from app.domains.teams.models import Team
from app.domains.teams.schemas import TeamCreate
from app.infrastructure.repositories.teams import TeamRepository


class TeamService:
    def __init__(self, repository: TeamRepository) -> None:
        self.repository = repository

    def create_team(
        self,
        db: Session,
        team_data: TeamCreate,
        owner_id: int | None = None,
    ) -> Team:
        try:
            return self.repository.create(
                db,
                code=team_data.code,
                name=team_data.name,
                owner_id=owner_id,
            )
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Team code already registered",
            ) from exc

    def list_teams(
        self,
        db: Session,
        user_id: int | None = None,
    ) -> list[Team]:
        if user_id is not None:
            is_admin = (
                db.query(Role.id)
                .join(user_roles, user_roles.c.role_id == Role.id)
                .filter(
                    user_roles.c.user_id == user_id,
                    Role.name == "admin",
                )
                .first()
                is not None
            )
            if not is_admin:
                return self.repository.list(db, owner_id=user_id)
        return self.repository.list(db)
