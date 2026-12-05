from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text

from app.core.config import settings


@pytest.mark.parametrize("with_legacy_schema", [False, True])
def test_migrations_create_schema_and_preserve_legacy_user(
    postgres_engine,
    monkeypatch,
    with_legacy_schema,
):
    if with_legacy_schema:
        with postgres_engine.begin() as connection:
            connection.exec_driver_sql(
                """
                CREATE TABLE users (
                    id SERIAL PRIMARY KEY,
                    username VARCHAR(50) NOT NULL,
                    hashed_password VARCHAR(255) NOT NULL
                )
                """
            )
            connection.exec_driver_sql(
                "CREATE UNIQUE INDEX ix_users_username ON users (username)"
            )
            connection.exec_driver_sql(
                "CREATE INDEX ix_users_id ON users (id)"
            )
            connection.exec_driver_sql(
                """
                CREATE TABLE teams (
                    id SERIAL PRIMARY KEY,
                    code VARCHAR(32) NOT NULL,
                    name VARCHAR(100) NOT NULL
                )
                """
            )
            connection.exec_driver_sql(
                "CREATE UNIQUE INDEX ix_teams_code ON teams (code)"
            )
            connection.exec_driver_sql(
                "CREATE INDEX ix_teams_id ON teams (id)"
            )
            connection.execute(
                text(
                    """
                    INSERT INTO users (username, hashed_password)
                    VALUES ('legacy_user', 'existing-hash')
                    """
                )
            )

    database_url = postgres_engine.url.render_as_string(hide_password=False)
    monkeypatch.setattr(settings, "SQLALCHEMY_DATABASE_URL", database_url)
    config = Config(str(Path(__file__).parents[3] / "alembic.ini"))
    command.upgrade(config, "head")

    inspector = inspect(postgres_engine)
    user_columns = {column["name"] for column in inspector.get_columns("users")}
    assert {
        "username",
        "email",
        "email_verified",
        "hashed_password",
        "is_active",
        "mfa_secret",
        "mfa_enabled",
        "mfa_last_counter",
    } <= user_columns
    table_names = set(inspector.get_table_names())
    assert {
        "auth_sessions",
        "refresh_tokens",
        "mfa_recovery_codes",
        "email_verification_tokens",
        "security_audit_logs",
    } <= table_names
    assert {"roles", "permissions", "role_permissions", "user_roles"} <= table_names
    index_names = {
        index["name"]
        for table_name in table_names
        for index in inspector.get_indexes(table_name)
    }
    assert not {
        "ix_password_reset_tokens_token_hash",
        "ix_refresh_tokens_token_hash",
        "ix_teams_id",
        "ix_users_id",
    }.intersection(index_names)
    team_columns = {column["name"] for column in inspector.get_columns("teams")}
    assert "owner_id" in team_columns

    with postgres_engine.connect() as connection:
        role_permissions = connection.execute(
            text(
                """
                SELECT roles.name, permissions.name
                FROM role_permissions
                JOIN roles ON roles.id = role_permissions.role_id
                JOIN permissions ON permissions.id = role_permissions.permission_id
                """
            )
        ).all()
        admin_permissions = {
            permission for role, permission in role_permissions if role == "admin"
        }
        assert "permissions.manage" in admin_permissions
        assert "teams.read" in admin_permissions
        assert "teams.read.all" in admin_permissions
        assert ("user", "teams.read") in role_permissions

        active_users = connection.execute(
            text("SELECT username, hashed_password, is_active FROM users")
        ).all()
        if with_legacy_schema:
            assert active_users == [("legacy_user", "existing-hash", True)]
            mfa_state = connection.execute(
                text(
                    "SELECT mfa_secret, mfa_enabled, mfa_last_counter FROM users"
                )
            ).all()
            assert mfa_state == [(None, False, None)]
            email_state = connection.execute(
                text("SELECT email, email_verified FROM users")
            ).all()
            assert email_state == [(None, False)]
            legacy_roles = connection.execute(
                text(
                    """
                    SELECT roles.name
                    FROM user_roles
                    JOIN roles ON roles.id = user_roles.role_id
                    JOIN users ON users.id = user_roles.user_id
                    WHERE users.username = 'legacy_user'
                    """
                )
            ).scalars().all()
            assert legacy_roles == ["user"]
        else:
            assert active_users == []
