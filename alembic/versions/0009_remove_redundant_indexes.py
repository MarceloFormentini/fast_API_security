"""Remove indexes already provided by primary and unique constraints.

Revision ID: 0009_remove_redundant_indexes
Revises: 0008_security_audit_logs
"""
from alembic import op

revision = "0009_remove_redundant_indexes"
down_revision = "0008_security_audit_logs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_index(
        "ix_password_reset_tokens_token_hash",
        table_name="password_reset_tokens",
    )
    op.drop_index("ix_refresh_tokens_token_hash", table_name="refresh_tokens")
    op.drop_index("ix_teams_id", table_name="teams")
    op.drop_index("ix_users_id", table_name="users")


def downgrade() -> None:
    op.create_index(
        "ix_users_id",
        "users",
        ["id"],
        unique=False,
    )
    op.create_index(
        "ix_teams_id",
        "teams",
        ["id"],
        unique=False,
    )
    op.create_index(
        "ix_refresh_tokens_token_hash",
        "refresh_tokens",
        ["token_hash"],
        unique=False,
    )
    op.create_index(
        "ix_password_reset_tokens_token_hash",
        "password_reset_tokens",
        ["token_hash"],
        unique=True,
    )
