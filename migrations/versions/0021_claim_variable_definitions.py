"""Claim immutable variable definitions across registered plugin versions."""

from io import BytesIO
from uuid import UUID

import sqlalchemy as sa
from alembic import context, op

from extractflowia.adapters.plugin_manifest_input import (
    InvalidPluginManifest,
    read_plugin_manifest,
)
from extractflowia.adapters.variable_definition_input import DefinitionInputFormat
from extractflowia.domain.identity import VariableDefinitionRef
from extractflowia.domain.variables import VariableDefinition

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    claims = op.create_table(
        "variable_definition_claims",
        sa.Column("variable_id", sa.Uuid, primary_key=True),
        sa.Column("version", sa.Text, primary_key=True),
        sa.Column("plugin_id", sa.Uuid, nullable=False),
        sa.Column("plugin_version", sa.Text, nullable=False),
        sa.ForeignKeyConstraint(
            ["plugin_id", "plugin_version"],
            ["plugin_versions.plugin_id", "plugin_versions.version"],
            name="fk_variable_definition_claim_plugin",
        ),
    )
    if context.is_offline_mode():
        op.execute("""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM plugin_versions) THEN
                    RAISE EXCEPTION 'Existing plugin definitions require an online migration';
                END IF;
            END
            $$;
        """)
        return

    connection = op.get_bind()
    connection.execute(sa.text("LOCK TABLE plugin_versions IN SHARE MODE"))
    definitions: dict[VariableDefinitionRef, tuple[VariableDefinition, UUID, str]] = {}
    try:
        with connection.execute(
            sa.text(
                "SELECT plugin_id, version, payload FROM plugin_versions ORDER BY plugin_id, version"
            ).execution_options(yield_per=32)
        ) as rows:
            for plugin_id, version, payload in rows:
                if (
                    not isinstance(plugin_id, UUID)
                    or not isinstance(version, str)
                    or not isinstance(payload, bytes)
                ):
                    raise RuntimeError("A stored plugin version is invalid")
                manifest = read_plugin_manifest(
                    BytesIO(payload), input_format=DefinitionInputFormat.JSON
                )
                if (manifest.reference.id, manifest.reference.version) != (
                    plugin_id,
                    version,
                ):
                    raise RuntimeError(
                        "A stored plugin version has an invalid identity"
                    )
                for definition in manifest.variables:
                    if definition.reference not in definitions:
                        definitions[definition.reference] = (
                            definition,
                            plugin_id,
                            version,
                        )
                    elif definitions[definition.reference][0] != definition:
                        raise RuntimeError(
                            "Conflicting historical variable definitions require resolution"
                        )
    except InvalidPluginManifest:
        raise RuntimeError("A stored plugin version could not be validated") from None
    for reference, (_, plugin_id, version) in definitions.items():
        connection.execute(
            claims.insert().values(
                variable_id=reference.variable_id,
                version=reference.version,
                plugin_id=plugin_id,
                plugin_version=version,
            )
        )


def downgrade() -> None:
    op.drop_table("variable_definition_claims")
