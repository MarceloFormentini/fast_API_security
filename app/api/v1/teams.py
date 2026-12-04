from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies import (
    AuthContext,
    get_current_auth_context,
    require_permission,
)
from app.domains.security_audit.service import record_audit_event
from app.domains.teams.models import Team
from app.domains.teams.schemas import TeamCreate, TeamRead
from app.domains.teams.service import TeamService
from app.infrastructure.database.session import get_db
from app.infrastructure.repositories.teams import TeamRepository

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
    request: Request,
    db: Session = Depends(get_db),
    context: AuthContext = Depends(get_current_auth_context),
) -> Team:
    created_team = team_service.create_team(db, team, owner_id=context.user.id)
    record_audit_event(
        db,
        request,
        "team.created",
        "success",
        user_id=context.user.id,
        details={"team_id": created_team.id},
    )
    return created_team


@router.get(
    "",
    response_model=list[TeamRead],
    dependencies=[Depends(require_permission("teams.read"))],
)
def list_teams(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    context: AuthContext = Depends(require_permission("teams.read")),
) -> list[Team]:
    return team_service.list_teams(
        db,
        user_id=context.user.id,
        limit=limit,
        offset=offset,
    )
