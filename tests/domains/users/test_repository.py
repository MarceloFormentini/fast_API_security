from app.infrastructure.repositories.users import UserRepository


def test_user_repository_hashes_password_and_reads_by_username_and_id(db_session_factory):
    repository = UserRepository()
    with db_session_factory() as db:
        created = repository.create(
            db,
            username="repository_user",
            password="repository-password",
        )

        by_username = repository.get_by_username(db, "repository_user")
        by_id = repository.get_by_id(db, created.id)

        assert created.hashed_password != "repository-password"
        assert by_username.id == created.id
        assert by_id.username == "repository_user"
        assert repository.get_by_username(db, "missing") is None
        assert repository.get_by_id(db, -1) is None
