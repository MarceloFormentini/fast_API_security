from sqlalchemy.orm import Session

from app.models.team import Team


class TeamRepository:
    def create(self, db: Session, code: str, name: str) -> Team:
        team = Team(code=code, name=name)
        db.add(team)
        db.commit()
        db.refresh(team)
        return team

    def list(self, db: Session) -> list[Team]:
        return db.query(Team).order_by(Team.id).all()
