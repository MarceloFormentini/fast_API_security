"""Add team ownership.

Revision ID: 0005_team_owner
Revises: 0004_rbac
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_team_owner"
down_revision = "0004_rbac"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("teams") as batch_op:
        batch_op.add_column(sa.Column("owner_id", sa.Integer(), nullable=True))
        batch_op.create_index("ix_teams_owner_id", ["owner_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_teams_owner_id_users",
            "users",
            ["owner_id"],
            ["id"],
            ondelete="CASCADE",
        )


def downgrade() -> None:
    with op.batch_alter_table("teams") as batch_op:
        batch_op.drop_constraint("fk_teams_owner_id_users", type_="foreignkey")
        batch_op.drop_index("ix_teams_owner_id")
        batch_op.drop_column("owner_id")
