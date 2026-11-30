from app.repositories.team import TeamRepository


def test_team_repository_creates_and_lists_in_id_order(db_session_factory):
    repository = TeamRepository()
    with db_session_factory() as db:
        first = repository.create(db, code="A", name="Alpha")
        second = repository.create(db, code="B", name="Beta")

        teams = repository.list(db)

        assert [team.id for team in teams] == [first.id, second.id]
        assert [team.code for team in teams] == ["A", "B"]
