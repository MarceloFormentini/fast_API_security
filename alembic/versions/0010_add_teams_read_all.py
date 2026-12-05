"""Add explicit permission for listing all teams.

Revision ID: 0010_add_teams_read_all
Revises: 0009_remove_redundant_indexes
"""
from alembic import op
import sqlalchemy as sa

revision = "0010_add_teams_read_all"
down_revision = "0009_remove_redundant_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    connection.execute(
        sa.text(
            """
            INSERT INTO permissions (name, description)
            VALUES (:name, :description)
            ON CONFLICT (name) DO NOTHING
            """
        ),
        {
            "name": "teams.read.all",
            "description": "View all teams",
        },
    )
    connection.execute(
        sa.text(
            """
            INSERT INTO role_permissions (role_id, permission_id)
            SELECT roles.id, permissions.id
            FROM roles
            CROSS JOIN permissions
            WHERE roles.name = 'admin'
                AND permissions.name = 'teams.read.all'
                AND NOT EXISTS (
                    SELECT 1
                    FROM role_permissions
                    WHERE role_id = roles.id
                        AND permission_id = permissions.id
                )
            """
        )
    )


def downgrade() -> None:
    connection = op.get_bind()
    connection.execute(
        sa.text(
            """
            DELETE FROM role_permissions
            WHERE permission_id IN (
                SELECT id FROM permissions WHERE name = :name
            )
            """
        ),
        {"name": "teams.read.all"},
    )
    connection.execute(
        sa.text("DELETE FROM permissions WHERE name = :name"),
        {"name": "teams.read.all"},
    )