from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domains.teams.models import Team


class TeamRepository:
    def create(
        self,
        db: Session,
        code: str,
        name: str,
        owner_id: int | None = None,
    ) -> Team:
        team = Team(code=code, name=name, owner_id=owner_id)
        db.add(team)
        db.flush()
        return team

    def list(
        self,
        db: Session,
        owner_id: int | None = None,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Team]:
        statement = select(Team)
        if owner_id is not None:
            statement = statement.where(Team.owner_id == owner_id)
        return list(
            db.scalars(
                statement.order_by(Team.id).limit(limit).offset(offset)
            ).all()
        )
