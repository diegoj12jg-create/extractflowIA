"""Reserve project-scoped external identities without replacing legacy entities."""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "entity_external_identities",
        sa.Column("project_id", sa.Uuid, primary_key=True),
        sa.Column("namespace_digest", sa.LargeBinary, primary_key=True),
        sa.Column("value_digest", sa.LargeBinary, primary_key=True),
        sa.Column("entity_id", sa.Uuid),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name="fk_entity_external_identities_project",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "entity_id"],
            ["entities.project_id", "entities.id"],
            name="fk_entity_external_identities_entity",
        ),
        sa.CheckConstraint(
            "octet_length(namespace_digest) = 32 AND octet_length(value_digest) = 32",
            name="ck_entity_external_identities_digest_length",
        ),
    )
    # Conflicting legacy claims stay occupied while the original records remain intact.
    op.execute("""
        INSERT INTO entity_external_identities
            (project_id, namespace_digest, value_digest, entity_id)
        SELECT entity.project_id,
               pg_catalog.sha256(pg_catalog.convert_to(identifier ->> 'namespace', 'UTF8')),
               pg_catalog.sha256(pg_catalog.convert_to(identifier ->> 'value', 'UTF8')),
               CASE WHEN count(DISTINCT entity.id) = 1
                    THEN (array_agg(DISTINCT entity.id))[1]
                    ELSE NULL END
        FROM entities AS entity
        CROSS JOIN LATERAL pg_catalog.jsonb_array_elements(entity.external_ids) AS identifier
        WHERE pg_catalog.jsonb_typeof(identifier -> 'namespace') = 'string'
          AND pg_catalog.jsonb_typeof(identifier -> 'value') = 'string'
        GROUP BY 1, 2, 3
    """)


def downgrade() -> None:
    op.drop_table("entity_external_identities")
