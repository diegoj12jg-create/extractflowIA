"""Retain registered declarative plugin versions."""

import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "plugin_versions",
        sa.Column("plugin_id", sa.Uuid, primary_key=True),
        sa.Column("version", sa.Text, primary_key=True),
        sa.Column("payload", sa.LargeBinary, nullable=False),
        sa.Column("active", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.CheckConstraint(
            "octet_length(payload) BETWEEN 1 AND 1048576",
            name="ck_plugin_version_payload_size",
        ),
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove preserved plugin versions")
