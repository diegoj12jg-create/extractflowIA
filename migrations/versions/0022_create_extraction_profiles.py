"""Store immutable versions of reusable extraction profiles."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "extraction_profiles",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("version", sa.Text, primary_key=True),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("plugins", JSONB, nullable=False),
        sa.Column("excluded_variables", JSONB, nullable=False),
        sa.CheckConstraint(
            "jsonb_typeof(plugins) = 'array' AND jsonb_typeof(excluded_variables) = 'array'",
            name="ck_extraction_profiles_selection",
        ),
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove preserved extraction profile versions")
