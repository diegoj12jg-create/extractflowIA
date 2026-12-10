"""Preserve prepared execution configuration and exact project-scoped references."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "execution_configurations",
        sa.Column("project_id", sa.Uuid, primary_key=True),
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("schema_integrity_id", sa.Text, nullable=False),
        sa.Column("profile_id", sa.Uuid, nullable=False),
        sa.Column("profile_version", sa.Text, nullable=False),
        sa.Column("limits", postgresql.JSONB, nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id", "schema_integrity_id"],
            [
                "extraction_schema_snapshots.project_id",
                "extraction_schema_snapshots.integrity_id",
            ],
            name="fk_execution_configuration_schema",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(limits) = 'array'", name="ck_execution_configuration_limits"
        ),
    )
    op.create_table(
        "execution_configuration_entities",
        sa.Column("project_id", sa.Uuid, primary_key=True),
        sa.Column("configuration_id", sa.Uuid, primary_key=True),
        sa.Column("entity_id", sa.Uuid, primary_key=True),
        sa.ForeignKeyConstraint(
            ["project_id", "configuration_id"],
            ["execution_configurations.project_id", "execution_configurations.id"],
            name="fk_execution_configuration_entity_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "entity_id"],
            ["entities.project_id", "entities.id"],
            name="fk_execution_configuration_entity_project",
        ),
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove preserved execution configurations")
