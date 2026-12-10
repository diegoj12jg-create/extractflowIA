"""Record explicit selection decisions in new execution configurations."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "execution_configurations", sa.Column("selection", JSONB(none_as_null=True))
    )
    op.create_check_constraint(
        "ck_execution_configuration_selection",
        "execution_configurations",
        "selection IS NULL OR jsonb_typeof(selection) = 'object'",
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove preserved execution selections")
