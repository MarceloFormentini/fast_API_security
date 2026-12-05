from app.domains.users.models import User
from app.infrastructure.repositories.teams import TeamRepository


def test_team_repository_creates_and_lists_in_id_order(db_session_factory):
    repository = TeamRepository()
    with db_session_factory() as db:
        first = repository.create(db, code="A", name="Alpha")
        second = repository.create(db, code="B", name="Beta")

        teams = repository.list(db)

        assert [team.id for team in teams] == [first.id, second.id]
        assert [team.code for team in teams] == ["A", "B"]


def test_team_repository_filters_by_owner(db_session_factory):
    repository = TeamRepository()
    with db_session_factory() as db:
        first_owner = User(username="owner_one", hashed_password="test-hash")
        second_owner = User(username="owner_two", hashed_password="test-hash")
        db.add_all([first_owner, second_owner])
        db.flush()

        owned = repository.create(
            db,
            code="OWNED",
            name="Owned",
            owner_id=first_owner.id,
        )
        repository.create(
            db,
            code="OTHER",
            name="Other",
            owner_id=second_owner.id,
        )

        teams = repository.list(db, owner_id=first_owner.id)

        assert [team.id for team in teams] == [owned.id]
