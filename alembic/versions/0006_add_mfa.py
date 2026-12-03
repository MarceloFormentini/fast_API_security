"""Add TOTP multi-factor authentication.

Revision ID: 0006_mfa
Revises: 0005_team_owner
"""
from alembic import op
import sqlalchemy as sa

revision = "0006_mfa"
down_revision = "0005_team_owner"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("mfa_secret", sa.String(length=512), nullable=True))
        batch_op.add_column(
            sa.Column(
                "mfa_enabled",
                sa.Boolean(),
                server_default=sa.false(),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column("mfa_last_counter", sa.Integer(), nullable=True)
        )

    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code_hash"),
    )
    op.create_index(
        "ix_mfa_recovery_codes_user_id",
        "mfa_recovery_codes",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_mfa_recovery_codes_user_id", table_name="mfa_recovery_codes")
    op.drop_table("mfa_recovery_codes")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("mfa_last_counter")
        batch_op.drop_column("mfa_enabled")
        batch_op.drop_column("mfa_secret")
