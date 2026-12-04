import pytest
from pydantic import ValidationError

from app.domains.teams.schemas import TeamCreate, TeamRead


def test_team_create_strips_field_whitespace():
    team = TeamCreate(code=" A1 ", name=" Team Name ")
    assert team.code == "A1"
    assert team.name == "Team Name"


@pytest.mark.parametrize(
    "payload",
    [
        {"code": "", "name": "Team"},
        {"code": "A1", "name": " "},
        {"code": "x" * 33, "name": "Team"},
        {"code": "A1", "name": "x" * 101},
        {"code": "A1", "name": "Team", "admin": True},
    ],
)
def test_team_create_rejects_invalid_payloads(payload):
    with pytest.raises(ValidationError):
        TeamCreate(**payload)


def test_team_read_supports_orm_attributes():
    class TeamRecord:
        id = 1
        code = "A1"
        name = "Alpha"

    assert TeamRead.model_validate(TeamRecord()).model_dump() == {
        "id": 1,
        "code": "A1",
        "name": "Alpha",
    }
