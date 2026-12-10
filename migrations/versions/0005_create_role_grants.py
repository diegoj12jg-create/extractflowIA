"""Persist scoped role grants and retain revocation history."""

from alembic import op
from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Text, Uuid, text

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "role_grants",
        Column("id", Uuid, primary_key=True),
        Column("principal_id", Uuid, nullable=False),
        Column("principal_kind", Text, nullable=False),
        Column("role_name", Text, nullable=False),
        Column("project_id", Uuid, ForeignKey("projects.id")),
        Column("granted_at", DateTime(timezone=True), nullable=False),
        Column("revoked_at", DateTime(timezone=True)),
        CheckConstraint(
            "principal_kind IN ('user', 'service')",
            name="ck_role_grants_principal_kind",
        ),
        CheckConstraint(
            "char_length(role_name) BETWEEN 1 AND 254",
            name="ck_role_grants_role_length",
        ),
        CheckConstraint(
            "revoked_at >= granted_at", name="ck_role_grants_revocation_order"
        ),
    )
    op.create_index(
        "uq_role_grants_active_platform",
        "role_grants",
        ["principal_kind", "principal_id", "role_name"],
        unique=True,
        postgresql_where=text("revoked_at IS NULL AND project_id IS NULL"),
    )
    op.create_index(
        "uq_role_grants_active_project",
        "role_grants",
        ["principal_kind", "principal_id", "role_name", "project_id"],
        unique=True,
        postgresql_where=text("revoked_at IS NULL AND project_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_table("role_grants")
