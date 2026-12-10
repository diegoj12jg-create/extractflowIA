"""Store immutable canonical schema snapshots by project and digest."""

import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "extraction_schema_snapshots",
        sa.Column(
            "project_id", sa.Uuid, sa.ForeignKey("projects.id"), primary_key=True
        ),
        sa.Column("integrity_id", sa.Text, primary_key=True),
        sa.Column("payload", sa.LargeBinary, nullable=False),
        sa.CheckConstraint(
            "octet_length(payload) BETWEEN 1 AND 4194304",
            name="ck_schema_snapshot_payload_size",
        ),
        sa.CheckConstraint(
            "integrity_id = pg_catalog.encode(pg_catalog.sha256(payload), 'hex')",
            name="ck_schema_snapshot_integrity",
        ),
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove preserved extraction schema snapshots")
