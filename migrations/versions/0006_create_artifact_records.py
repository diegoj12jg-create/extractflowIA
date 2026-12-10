"""Add staged operational artifact records and verified content references."""

from alembic import op
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Text,
    Uuid,
)

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "artifact_records",
        Column("id", Uuid, primary_key=True),
        Column("project_id", Uuid, ForeignKey("projects.id"), nullable=False),
        Column("kind", Text, nullable=False),
        Column("media_type", Text, nullable=False),
        Column("store_name", Text, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
        Column("size_bytes", BigInteger),
        Column("sha256", Text),
        CheckConstraint(
            "(size_bytes IS NULL) = (sha256 IS NULL)", name="ck_artifact_reference_pair"
        ),
        CheckConstraint("size_bytes >= 0", name="ck_artifact_reference_size"),
        CheckConstraint(
            "sha256 ~ '^[0-9a-f]{64}$'", name="ck_artifact_reference_sha256"
        ),
    )
    op.create_index(
        "ix_artifact_records_project_id", "artifact_records", ["project_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_artifact_records_project_id", table_name="artifact_records")
    op.drop_table("artifact_records")
