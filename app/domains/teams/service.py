from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domains.authorization.models import Permission, role_permissions, user_roles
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
            team = self.repository.create(
                db,
                code=team_data.code,
                name=team_data.name,
                owner_id=owner_id,
            )
            db.commit()
            db.refresh(team)
            return team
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
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Team]:
        if user_id is not None:
            can_read_all = db.scalar(
                select(Permission.id)
                .join(
                    role_permissions,
                    role_permissions.c.permission_id == Permission.id,
                )
                .join(user_roles, user_roles.c.role_id == role_permissions.c.role_id)
                .where(
                    user_roles.c.user_id == user_id,
                    Permission.name == "teams.read.all",
                )
                .limit(1)
            ) is not None
            if not can_read_all:
                return self.repository.list(
                    db,
                    owner_id=user_id,
                    limit=limit,
                    offset=offset,
                )
        return self.repository.list(db, limit=limit, offset=offset)
