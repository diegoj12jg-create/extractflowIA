"""Index expired login counters and record the resource targeted by an audit event."""

from alembic import op
from sqlalchemy import Column, Uuid

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("security_audit_events", Column("resource_id", Uuid))
    op.create_index("ix_sessions_principal_id", "sessions", ["principal_id"])
    op.create_index(
        "ix_login_attempts_expiry_digest",
        "login_attempts",
        ["expires_at", "key_digest"],
    )


def downgrade() -> None:
    op.drop_index("ix_login_attempts_expiry_digest", table_name="login_attempts")
    op.drop_index("ix_sessions_principal_id", table_name="sessions")
    op.drop_column("security_audit_events", "resource_id")
