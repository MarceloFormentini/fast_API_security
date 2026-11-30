"""Create the initial users and teams tables.

Revision ID: 0001_initial
Revises:
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)

    if not inspector.has_table("users"):
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("username", sa.String(length=50), nullable=False),
            sa.Column("hashed_password", sa.String(length=255), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )

    if not inspector.has_table("teams"):
        op.create_table(
            "teams",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("code", sa.String(length=32), nullable=False),
            sa.Column("name", sa.String(length=100), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )

    inspector = inspect(bind)
    indexes = {
        table: {index["name"] for index in inspector.get_indexes(table)}
        for table in ("users", "teams")
    }
    if "ix_users_id" not in indexes["users"]:
        op.create_index("ix_users_id", "users", ["id"], unique=False)
    if "ix_users_username" not in indexes["users"]:
        op.create_index("ix_users_username", "users", ["username"], unique=True)
    if "ix_teams_id" not in indexes["teams"]:
        op.create_index("ix_teams_id", "teams", ["id"], unique=False)
    if "ix_teams_code" not in indexes["teams"]:
        op.create_index("ix_teams_code", "teams", ["code"], unique=True)


def downgrade() -> None:
    # This baseline may adopt pre-existing tables; dropping them could destroy user data.
    pass
