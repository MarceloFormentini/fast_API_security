from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from threading import Barrier

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.security import create_refresh_token, hash_refresh_token
from app.domains.authentication.models import AuthSession, RefreshToken
from app.domains.authentication.service import AuthService
from app.domains.security_audit.models import SecurityAuditLog
from app.domains.teams.models import Team
from app.domains.users.models import User
from app.infrastructure.database.session import Base
from app.infrastructure.repositories.users import UserRepository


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


@pytest.mark.postgres
def test_concurrent_refresh_rejects_reuse_and_revokes_session(postgres_engine):
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=1)
    raw_token = create_refresh_token()

    with Session(postgres_engine) as db, db.begin():
        user = User(username="concurrent-refresh-user", hashed_password="hash")
        auth_session = AuthSession(
            id="concurrent-refresh-session",
            user=user,
            created_at=now,
            last_used_at=now,
            expires_at=expires_at,
        )
        auth_session.refresh_tokens.append(
            RefreshToken(
                token_hash=hash_refresh_token(raw_token),
                created_at=now,
                expires_at=expires_at,
            )
        )
        db.add(auth_session)

    barrier = Barrier(2)

    def refresh_once() -> int:
        barrier.wait(timeout=10)
        with Session(postgres_engine) as db:
            service = AuthService(UserRepository())
            try:
                service.refresh(db, raw_token)
            except HTTPException as error:
                return error.status_code
            return 200

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(refresh_once) for _ in range(2)]
        results = [future.result(timeout=30) for future in futures]

    assert sorted(results) == [200, 401]
    with Session(postgres_engine) as db:
        auth_session = db.get(AuthSession, "concurrent-refresh-session")
        assert auth_session is not None
        assert auth_session.revoked_at is not None
        refresh_tokens = db.scalars(
            select(RefreshToken).where(
                RefreshToken.session_id == auth_session.id,
            )
        ).all()
        assert len(refresh_tokens) == 2
