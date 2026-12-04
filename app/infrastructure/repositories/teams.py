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
        db.commit()
        db.refresh(team)
        return team

    def list(self, db: Session, owner_id: int | None = None) -> list[Team]:
        query = db.query(Team)
        if owner_id is not None:
            query = query.filter(Team.owner_id == owner_id)
        return query.order_by(Team.id).all()
