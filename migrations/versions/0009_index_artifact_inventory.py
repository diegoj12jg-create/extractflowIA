"""Index ordered artifact inventory queries by project and store."""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_artifact_records_inventory",
        "artifact_records",
        ["project_id", "store_name", "created_at", "id"],
    )


def downgrade() -> None:
    op.drop_index("ix_artifact_records_inventory", table_name="artifact_records")
