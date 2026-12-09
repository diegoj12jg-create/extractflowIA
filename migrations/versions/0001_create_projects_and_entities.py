"""Create initial project and entity records."""

from alembic import op
from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Text, Uuid
from sqlalchemy.dialects.postgresql import ARRAY, JSONB

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "projects",
        Column("id", Uuid, primary_key=True),
        Column("name", Text, nullable=False),
        Column("description", Text, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
        Column("updated_at", DateTime(timezone=True), nullable=False),
        CheckConstraint("updated_at >= created_at", name="ck_projects_timestamp_order"),
    )
    op.create_table(
        "entities",
        Column("id", Uuid, primary_key=True),
        Column("project_id", Uuid, ForeignKey("projects.id"), nullable=False),
        Column("name", Text, nullable=False),
        Column("entity_type", Text, nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
        Column("updated_at", DateTime(timezone=True), nullable=False),
        Column("aliases", ARRAY(Text), nullable=False),
        Column("external_ids", JSONB, nullable=False),
        CheckConstraint("updated_at >= created_at", name="ck_entities_timestamp_order"),
        CheckConstraint(
            "jsonb_typeof(external_ids) = 'array'",
            name="ck_entities_external_ids_array",
        ),
    )
    op.create_index("ix_entities_project_id", "entities", ["project_id"])


def downgrade() -> None:
    op.drop_index("ix_entities_project_id", table_name="entities")
    op.drop_table("entities")
    op.drop_table("projects")
