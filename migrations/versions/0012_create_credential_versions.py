"""Store versioned credential metadata and protected locator references."""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "credential_versions",
        sa.Column("credential_id", sa.Uuid, primary_key=True),
        sa.Column("version", sa.BigInteger, primary_key=True),
        sa.Column("category", sa.Text, nullable=False),
        sa.Column("service_id", sa.Text, nullable=False),
        sa.Column("provider", sa.Text, nullable=False),
        sa.Column("locator_key", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("validated_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("version > 0", name="ck_credential_versions_positive"),
        sa.CheckConstraint(
            "status IN ('staged', 'active', 'disabled')",
            name="ck_credential_versions_status",
        ),
        sa.CheckConstraint(
            "status <> 'active' OR validated_at IS NOT NULL",
            name="ck_credential_versions_active_validated",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR status = 'disabled'",
            name="ck_credential_versions_revoked_disabled",
        ),
    )


def downgrade() -> None:
    op.drop_table("credential_versions")
