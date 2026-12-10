"""Open PostgreSQL configuration repositories after workload readiness checks."""

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from extractflowia.ports.persistence import StorageCapability

from .execution_configurations import PostgreSQLExecutionConfigurations
from .extraction_profiles import PostgreSQLExtractionProfiles
from .plugin_catalog import PostgreSQLPluginCatalog
from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import (
    entities,
    execution_configuration_entities,
    execution_configurations,
    extraction_profiles,
    extraction_schema_snapshots,
    plugin_versions,
    project_profile_defaults,
    projects,
    security_audit_events,
    variable_definition_claims,
)
from .schema_snapshots import PostgreSQLSchemaSnapshots


@dataclass(frozen=True, slots=True)
class ConfigurationStorage:
    plugins: PostgreSQLPluginCatalog
    profiles: PostgreSQLExtractionProfiles
    schemas: PostgreSQLSchemaSnapshots
    configurations: PostgreSQLExecutionConfigurations


async def open_postgresql_configuration_storage(
    bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
) -> ConfigurationStorage:
    """Verify the caller-owned database before exposing the configuration stores."""
    read = TablePrivilege.SELECT
    insert = TablePrivilege.INSERT
    update = TablePrivilege.UPDATE
    tables = (
        RequiredTableAccess(plugin_versions.name, frozenset({read, insert, update})),
        RequiredTableAccess(variable_definition_claims.name, frozenset({read, insert})),
        RequiredTableAccess(extraction_profiles.name, frozenset({read, insert})),
        RequiredTableAccess(
            project_profile_defaults.name, frozenset({read, insert, update})
        ),
        # Updating a default locks its project row, including when no default exists.
        RequiredTableAccess(projects.name, frozenset({read, update})),
        RequiredTableAccess(entities.name, frozenset({read})),
        RequiredTableAccess(
            extraction_schema_snapshots.name, frozenset({read, insert})
        ),
        RequiredTableAccess(execution_configurations.name, frozenset({read, insert})),
        RequiredTableAccess(
            execution_configuration_entities.name, frozenset({read, insert})
        ),
        RequiredTableAccess(security_audit_events.name, frozenset({insert})),
    )
    await check_postgresql_bind_readiness(
        bind,
        PostgreSQLReadinessRequirement(
            schema,
            revision,
            tables,
            frozenset(
                {
                    StorageCapability.TRANSACTIONS,
                    StorageCapability.ATOMIC_UPDATES,
                    StorageCapability.UNIQUE_CONSTRAINTS,
                    StorageCapability.CONCURRENT_ACCESS,
                }
            ),
        ),
    )
    return ConfigurationStorage(
        PostgreSQLPluginCatalog(bind),
        PostgreSQLExtractionProfiles(bind),
        PostgreSQLSchemaSnapshots(bind),
        PostgreSQLExecutionConfigurations(bind),
    )
