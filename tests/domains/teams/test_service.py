import pytest
from fastapi import HTTPException

from app.domains.teams.schemas import TeamCreate
from app.domains.teams.service import TeamService
from app.infrastructure.repositories.teams import TeamRepository


def test_team_service_creates_and_lists_teams(db_session_factory):
    service = TeamService(TeamRepository())
    with db_session_factory() as db:
        created = service.create_team(
            db,
            TeamCreate(code="S1", name="Service Team"),
        )

        assert created.code == "S1"
        assert [team.id for team in service.list_teams(db)] == [created.id]


def test_team_service_maps_duplicate_code_to_conflict(db_session_factory):
    service = TeamService(TeamRepository())
    with db_session_factory() as db:
        payload = TeamCreate(code="DUP", name="Duplicate")
        service.create_team(db, payload)

        with pytest.raises(HTTPException) as error:
            service.create_team(db, payload)

        assert error.value.status_code == 409
        assert db.is_active
