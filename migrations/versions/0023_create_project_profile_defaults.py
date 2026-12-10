"""Select exact reusable profile versions as project defaults."""

import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "project_profile_defaults",
        sa.Column(
            "project_id", sa.Uuid, sa.ForeignKey("projects.id"), primary_key=True
        ),
        sa.Column("profile_id", sa.Uuid, nullable=False),
        sa.Column("profile_version", sa.Text, nullable=False),
        sa.ForeignKeyConstraint(
            ["profile_id", "profile_version"],
            ["extraction_profiles.id", "extraction_profiles.version"],
            name="fk_project_profile_default_version",
        ),
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove project profile defaults")
