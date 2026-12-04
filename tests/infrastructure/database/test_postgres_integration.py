import os

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.domains.security_audit.models import SecurityAuditLog
from app.domains.teams.models import Team
from app.domains.users.models import User
from app.infrastructure.database.session import Base


@pytest.fixture(scope="module")
def postgres_engine():
    database_url = os.getenv("POSTGRES_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("Set POSTGRES_TEST_DATABASE_URL to run PostgreSQL integration tests")

    url = make_url(database_url)
    if url.get_backend_name() != "postgresql" or not (
        url.database and url.database.endswith("_test")
    ):
        pytest.fail(
            "POSTGRES_TEST_DATABASE_URL must point to a PostgreSQL database "
            "whose name ends with '_test'"
        )

    test_engine = create_engine(database_url, pool_pre_ping=True)
    try:
        Base.metadata.drop_all(test_engine)
        Base.metadata.create_all(test_engine)
        yield test_engine
    finally:
        Base.metadata.drop_all(test_engine)
        test_engine.dispose()


@pytest.mark.postgres
def test_postgres_relationships_constraints_and_foreign_key_actions(postgres_engine):
    with Session(postgres_engine) as db, db.begin():
        user = User(username="postgres-integration-user", hashed_password="hash")
        team = Team(code="pg-integration", name="PostgreSQL integration", owner=user)
        audit_log = SecurityAuditLog(
            user=user,
            event_type="test.integration",
            result="success",
        )
        db.add_all([user, team, audit_log])
        db.flush()
        user_id = user.id
        team_id = team.id
        audit_log_id = audit_log.id

    with Session(postgres_engine) as db, db.begin():
        user = db.get(User, user_id)
        assert user is not None
        assert db.scalar(select(Team.id).where(Team.owner_id == user_id)) == team_id
        db.delete(user)
        db.flush()
        assert db.get(Team, team_id) is None
        audit_log = db.get(SecurityAuditLog, audit_log_id)
        assert audit_log is not None
        assert audit_log.user_id is None
