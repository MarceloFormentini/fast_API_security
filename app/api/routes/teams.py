from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.dependencies import require_permission
from app.db.session import get_db
from app.models.team import Team
from app.repositories.team import TeamRepository
from app.schemas.team import TeamCreate, TeamRead
from app.services.team import TeamService

router = APIRouter(
    prefix="/teams",
    tags=["teams"],
)
team_service = TeamService(TeamRepository())


@router.post(
    "",
    response_model=TeamRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("teams.create"))],
)
def create_team(
    team: TeamCreate,
    db: Session = Depends(get_db),
) -> Team:
    return team_service.create_team(db, team)


@router.get(
    "",
    response_model=list[TeamRead],
    dependencies=[Depends(require_permission("teams.read"))],
)
def list_teams(
    db: Session = Depends(get_db),
) -> list[Team]:
    return team_service.list_teams(db)
