"""Support ordered result pagination by project, entity and definition."""

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

_INDEX = "ix_variable_results_project_entity_definition"
_SCOPE = ["project_id", "entity_id", "variable_id", "variable_version"]


def upgrade() -> None:
    op.drop_index(_INDEX, table_name="variable_results")
    op.create_index(_INDEX, "variable_results", [*_SCOPE, "id"])


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="variable_results")
    op.create_index(_INDEX, "variable_results", _SCOPE)
