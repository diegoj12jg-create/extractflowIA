"""Index chronological security audit pages within one correlation."""

from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None

_TABLE = "security_audit_events"
_PREVIOUS_INDEX = "ix_security_audit_events_correlation_id"
_ORDERED_INDEX = "ix_security_audit_events_correlation_order"


def upgrade() -> None:
    op.create_index(_ORDERED_INDEX, _TABLE, ["correlation_id", "occurred_at", "id"])
    op.drop_index(_PREVIOUS_INDEX, table_name=_TABLE)


def downgrade() -> None:
    op.create_index(_PREVIOUS_INDEX, _TABLE, ["correlation_id"])
    op.drop_index(_ORDERED_INDEX, table_name=_TABLE)
