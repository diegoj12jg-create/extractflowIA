"""Add session digests and structured security audit records."""

from alembic import op
from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    LargeBinary,
    Text,
    UniqueConstraint,
    Uuid,
)

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sessions",
        Column("id", Uuid, primary_key=True),
        Column("principal_id", Uuid, nullable=False),
        Column("token_digest", LargeBinary, nullable=False),
        Column("issued_at", DateTime(timezone=True), nullable=False),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("revoked_at", DateTime(timezone=True)),
        UniqueConstraint("token_digest", name="uq_sessions_token_digest"),
        CheckConstraint(
            "octet_length(token_digest) = 32", name="ck_sessions_digest_length"
        ),
        CheckConstraint("expires_at > issued_at", name="ck_sessions_expiry_order"),
        CheckConstraint("revoked_at >= issued_at", name="ck_sessions_revocation_order"),
    )
    op.create_table(
        "security_audit_events",
        Column("id", Uuid, primary_key=True),
        Column("occurred_at", DateTime(timezone=True), nullable=False),
        Column("action", Text, nullable=False),
        Column("outcome", Text, nullable=False),
        Column("correlation_id", Uuid, nullable=False),
        Column("actor_id", Uuid),
        Column("actor_kind", Text),
        CheckConstraint(
            "(actor_id IS NULL) = (actor_kind IS NULL)",
            name="ck_security_audit_actor_pair",
        ),
        CheckConstraint(
            "actor_kind IN ('user', 'service')", name="ck_security_audit_actor_kind"
        ),
        CheckConstraint(
            "outcome IN ('approved', 'denied')", name="ck_security_audit_outcome"
        ),
    )
    op.create_index(
        "ix_security_audit_events_correlation_id",
        "security_audit_events",
        ["correlation_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_security_audit_events_correlation_id", table_name="security_audit_events"
    )
    op.drop_table("security_audit_events")
    op.drop_table("sessions")
