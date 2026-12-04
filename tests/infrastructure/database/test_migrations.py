import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from app.core.config import settings


@pytest.mark.parametrize("with_legacy_schema", [False, True])
def test_migrations_create_schema_and_preserve_legacy_user(
    tmp_path,
    monkeypatch,
    with_legacy_schema,
):
    database_path = tmp_path / "migration-test.db"
    if with_legacy_schema:
        connection = sqlite3.connect(database_path)
        connection.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username VARCHAR NOT NULL,
                hashed_password VARCHAR NOT NULL
            );
            CREATE UNIQUE INDEX ix_users_username ON users (username);
            CREATE INDEX ix_users_id ON users (id);
            CREATE TABLE teams (
                id INTEGER PRIMARY KEY,
                code VARCHAR NOT NULL,
                name VARCHAR NOT NULL
            );
            CREATE UNIQUE INDEX ix_teams_code ON teams (code);
            CREATE INDEX ix_teams_id ON teams (id);
            INSERT INTO users (username, hashed_password)
            VALUES ('legacy_user', 'existing-hash');
            """
        )
        connection.commit()
        connection.close()

    monkeypatch.setattr(
        settings,
        "SQLALCHEMY_DATABASE_URL",
        f"sqlite:///{database_path.as_posix()}",
    )
    config = Config(str(Path(__file__).parents[3] / "alembic.ini"))
    command.upgrade(config, "head")

    connection = sqlite3.connect(database_path)
    user_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(users)").fetchall()
    }
    assert {
        "username",
        "hashed_password",
        "is_active",
        "mfa_secret",
        "mfa_enabled",
        "mfa_last_counter",
    } <= user_columns
    table_names = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    assert {
        "auth_sessions",
        "refresh_tokens",
        "mfa_recovery_codes",
        "security_audit_logs",
    } <= table_names
    assert {"roles", "permissions", "role_permissions", "user_roles"} <= table_names
    index_names = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        ).fetchall()
    }
    assert not {
        "ix_password_reset_tokens_token_hash",
        "ix_refresh_tokens_token_hash",
        "ix_teams_id",
        "ix_users_id",
    }.intersection(index_names)
    team_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(teams)").fetchall()
    }
    assert "owner_id" in team_columns
    role_permissions = connection.execute(
        """
        SELECT roles.name, permissions.name
        FROM role_permissions
        JOIN roles ON roles.id = role_permissions.role_id
        JOIN permissions ON permissions.id = role_permissions.permission_id
        """
    ).fetchall()
    admin_permissions = {
        permission for role, permission in role_permissions if role == "admin"
    }
    assert "permissions.manage" in admin_permissions
    assert "teams.read" in admin_permissions
    assert ("user", "teams.read") in role_permissions
    active_users = connection.execute(
        "SELECT username, hashed_password, is_active FROM users"
    ).fetchall()
    if with_legacy_schema:
        assert active_users == [("legacy_user", "existing-hash", 1)]
        mfa_state = connection.execute(
            "SELECT mfa_secret, mfa_enabled, mfa_last_counter FROM users"
        ).fetchall()
        assert mfa_state == [(None, 0, None)]
        legacy_roles = connection.execute(
            """
            SELECT roles.name
            FROM user_roles
            JOIN roles ON roles.id = user_roles.role_id
            JOIN users ON users.id = user_roles.user_id
            WHERE users.username = 'legacy_user'
            """
        ).fetchall()
        assert legacy_roles == [("user",)]
    else:
        assert active_users == []
    connection.close()
