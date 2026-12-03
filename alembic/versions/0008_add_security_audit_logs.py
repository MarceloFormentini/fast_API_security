"""Add persistent security audit logs.

Revision ID: 0008_security_audit_logs
Revises: 0007_password_reset
"""
from alembic import op
import sqlalchemy as sa

revision = "0008_security_audit_logs"
down_revision = "0007_password_reset"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_audit_logs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("application_id", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("result", sa.String(length=16), nullable=False),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("correlation_id", sa.String(length=36), nullable=True),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_security_audit_logs_user_id",
        "security_audit_logs",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_security_audit_logs_application_id",
        "security_audit_logs",
        ["application_id"],
        unique=False,
    )
    op.create_index(
        "ix_security_audit_logs_created_at",
        "security_audit_logs",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_security_audit_logs_event_type",
        "security_audit_logs",
        ["event_type"],
        unique=False,
    )
    op.create_index(
        "ix_security_audit_logs_correlation_id",
        "security_audit_logs",
        ["correlation_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_security_audit_logs_correlation_id",
        table_name="security_audit_logs",
    )
    op.drop_index(
        "ix_security_audit_logs_event_type",
        table_name="security_audit_logs",
    )
    op.drop_index(
        "ix_security_audit_logs_created_at",
        table_name="security_audit_logs",
    )
    op.drop_index(
        "ix_security_audit_logs_application_id",
        table_name="security_audit_logs",
    )
    op.drop_index(
        "ix_security_audit_logs_user_id",
        table_name="security_audit_logs",
    )
    op.drop_table("security_audit_logs")
