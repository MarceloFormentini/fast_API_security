"""Add roles and persisted permissions.

Revision ID: 0004_rbac
Revises: 0003_auth_sessions
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_rbac"
down_revision = "0003_auth_sessions"
branch_labels = None
depends_on = None

PERMISSIONS = {
    "users.read": "View users",
    "users.create": "Create users",
    "users.update": "Update users",
    "users.delete": "Delete users",
    "teams.read": "View teams",
    "teams.create": "Create teams",
    "teams.update": "Update teams",
    "teams.delete": "Delete teams",
    "reports.read": "View reports",
    "reports.export": "Export reports",
    "permissions.manage": "Manage roles and permissions",
}


def upgrade() -> None:
    op.create_table(
        "roles",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_roles_name", "roles", ["name"], unique=True)
    op.create_table(
        "permissions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_permissions_name", "permissions", ["name"], unique=True)
    op.create_table(
        "role_permissions",
        sa.Column("role_id", sa.Integer(), nullable=False),
        sa.Column("permission_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["permission_id"], ["permissions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("role_id", "permission_id"),
    )
    op.create_table(
        "user_roles",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("role_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "role_id"),
    )

    connection = op.get_bind()
    for name, description in PERMISSIONS.items():
        connection.execute(
            sa.text(
                "INSERT INTO permissions (name, description) VALUES "
                "(:name, :description)"
            ),
            {"name": name, "description": description},
        )
    connection.execute(
        sa.text(
            "INSERT INTO roles (name, description) VALUES "
            "('admin', 'Administrator with full system access'), "
            "('user', 'Standard user with minimum access')"
        )
    )

    permission_rows = connection.execute(
        sa.text("SELECT id, name FROM permissions")
    ).fetchall()
    role_rows = dict(
        connection.execute(sa.text("SELECT name, id FROM roles")).fetchall()
    )
    permission_ids = {name: permission_id for permission_id, name in permission_rows}
    for permission_id in permission_ids.values():
        connection.execute(
            sa.text(
                "INSERT INTO role_permissions (role_id, permission_id) "
                "VALUES (:role_id, :permission_id)"
            ),
            {"role_id": role_rows["admin"], "permission_id": permission_id},
        )
    connection.execute(
        sa.text(
            "INSERT INTO role_permissions (role_id, permission_id) "
            "VALUES (:role_id, :permission_id)"
        ),
        {
            "role_id": role_rows["user"],
            "permission_id": permission_ids["teams.read"],
        },
    )
    users = connection.execute(sa.text("SELECT id FROM users")).fetchall()
    for (user_id,) in users:
        connection.execute(
            sa.text(
                "INSERT INTO user_roles (user_id, role_id) "
                "VALUES (:user_id, :role_id)"
            ),
            {"user_id": user_id, "role_id": role_rows["user"]},
        )


def downgrade() -> None:
    op.drop_table("user_roles")
    op.drop_table("role_permissions")
    op.drop_index("ix_permissions_name", table_name="permissions")
    op.drop_table("permissions")
    op.drop_index("ix_roles_name", table_name="roles")
    op.drop_table("roles")
