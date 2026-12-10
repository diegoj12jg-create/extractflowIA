"""Record artifact retirement and prevent it while required references are held."""

from alembic import op
from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Text, Uuid

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("artifact_records", Column("retired_at", DateTime(timezone=True)))
    op.create_table(
        "artifact_holds",
        Column(
            "artifact_id", Uuid, ForeignKey("artifact_records.id"), primary_key=True
        ),
        Column("holder_id", Uuid, primary_key=True),
        Column("kind", Text, primary_key=True),
        Column("released_at", DateTime(timezone=True)),
        CheckConstraint(
            "kind IN ('execution', 'history', 'recovery')",
            name="ck_artifact_holds_kind",
        ),
    )


def downgrade() -> None:
    op.drop_table("artifact_holds")
    op.drop_column("artifact_records", "retired_at")
