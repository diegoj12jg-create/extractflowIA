"""Persist project-scoped entity collections and their membership."""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "entity_groups",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("project_id", sa.Uuid, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name="fk_entity_groups_project"
        ),
        sa.UniqueConstraint("project_id", "id", name="uq_entity_groups_project_id"),
    )
    op.create_table(
        "entity_group_members",
        sa.Column("project_id", sa.Uuid, primary_key=True),
        sa.Column("group_id", sa.Uuid, primary_key=True),
        sa.Column("entity_id", sa.Uuid, primary_key=True),
        sa.ForeignKeyConstraint(
            ["project_id", "group_id"],
            ["entity_groups.project_id", "entity_groups.id"],
            name="fk_entity_group_members_group",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "entity_id"],
            ["entities.project_id", "entities.id"],
            name="fk_entity_group_members_entity",
        ),
    )


def downgrade() -> None:
    op.drop_table("entity_group_members")
    op.drop_table("entity_groups")
