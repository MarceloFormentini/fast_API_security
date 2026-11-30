from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.team import Team
from app.repositories.team import TeamRepository
from app.schemas.team import TeamCreate


class TeamService:
    def __init__(self, repository: TeamRepository) -> None:
        self.repository = repository

    def create_team(self, db: Session, team_data: TeamCreate) -> Team:
        try:
            return self.repository.create(
                db,
                code=team_data.code,
                name=team_data.name,
            )
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Team code already registered",
            ) from exc

    def list_teams(self, db: Session) -> list[Team]:
        return self.repository.list(db)
