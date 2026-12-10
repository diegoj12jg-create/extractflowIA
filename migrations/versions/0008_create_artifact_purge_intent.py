"""Track recoverable physical cleanup of retired artifacts."""

from alembic import op
from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Uuid

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "artifact_purges",
        Column(
            "artifact_id", Uuid, ForeignKey("artifact_records.id"), primary_key=True
        ),
        Column("requested_at", DateTime(timezone=True), nullable=False),
        Column("completed_at", DateTime(timezone=True)),
        CheckConstraint("completed_at >= requested_at", name="ck_artifact_purge_order"),
    )


def downgrade() -> None:
    op.drop_table("artifact_purges")
