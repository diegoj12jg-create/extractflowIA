"""Store versioned variable results in a shared relational table."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_entities_project_id", "entities", ["project_id", "id"]
    )
    op.create_table(
        "variable_results",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("project_id", sa.Uuid, nullable=False),
        sa.Column("entity_id", sa.Uuid, nullable=False),
        sa.Column("variable_id", sa.Uuid, nullable=False),
        sa.Column("variable_version", sa.Text, nullable=False),
        sa.Column("execution_id", sa.Uuid, nullable=False),
        sa.Column("value_kind", sa.Text, nullable=False),
        sa.Column("value", sa.JSON, nullable=False),
        sa.Column("evidence_ids", postgresql.ARRAY(sa.Uuid), nullable=False),
        sa.Column("availability", sa.Text, nullable=False),
        sa.Column("processing", sa.Text, nullable=False),
        sa.Column("validation", sa.Text, nullable=False),
        sa.Column("consensus", sa.Text, nullable=False),
        sa.Column("acceptance", sa.Text, nullable=False),
        sa.Column("recovery", sa.Text, nullable=False),
        sa.Column("consensus_id", sa.Uuid),
        sa.Column("validation_id", sa.Uuid),
        sa.Column("confidence_id", sa.Uuid),
        sa.Column("revision_id", sa.Uuid),
        sa.Column("explanation", sa.Text),
        sa.Column("unit", sa.Text),
        sa.Column("currency", sa.Text),
        sa.Column("observation_scope", sa.Text),
        sa.Column("precision", sa.BigInteger),
        sa.Column("period_start", sa.Date),
        sa.Column("period_end", sa.Date),
        sa.Column("publication_date", sa.Date),
        sa.Column("availability_date", sa.Date),
        sa.Column("data_cutoff", sa.DateTime(timezone=True)),
        sa.Column("retrieved_at", sa.DateTime(timezone=True)),
        sa.Column("extracted_at", sa.DateTime(timezone=True)),
        sa.Column("validated_at", sa.DateTime(timezone=True)),
        sa.Column("revised_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["project_id", "entity_id"],
            ["entities.project_id", "entities.id"],
            name="fk_variable_results_project_entity",
        ),
        sa.CheckConstraint(
            "(period_start IS NULL AND period_end IS NULL) OR "
            "(period_start IS NOT NULL AND period_end IS NOT NULL AND period_end >= period_start)",
            name="ck_variable_results_period",
        ),
    )
    op.create_index(
        "ix_variable_results_project_entity_definition",
        "variable_results",
        ["project_id", "entity_id", "variable_id", "variable_version"],
    )


def downgrade() -> None:
    op.drop_table("variable_results")
    op.drop_constraint("uq_entities_project_id", "entities", type_="unique")
