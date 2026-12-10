"""Compose verified extraction configuration services for a caller-owned database."""

from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from extractflowia.adapters.plugin_directory import LocalPluginDirectories
from extractflowia.application.execution_configuration_review import (
    ExecutionConfigurationReview,
)
from extractflowia.application.execution_preflight import ExecutionPreflight
from extractflowia.application.execution_preparation import ExecutionPreparation
from extractflowia.application.extraction_profiles import (
    ExtractionProfileCompatibility,
    ExtractionProfiles,
)
from extractflowia.application.plugin_catalog import PluginCatalogAdministration
from extractflowia.application.plugin_discovery import (
    PluginDiscovery,
    PluginDiscoveryResult,
)
from extractflowia.application.profile_defaults import ProjectProfileDefaults
from extractflowia.application.schema_snapshots import SchemaSnapshots
from extractflowia.security.authorization import AuthorizationService, Principal

from .configuration_storage import open_postgresql_configuration_storage
from .projects import PostgreSQLProjectPersistence
from .security import PostgreSQLSecurityStore


@dataclass(frozen=True, slots=True)
class StartupPluginDiscovery:
    directories: tuple[Path, ...]
    actor: Principal
    correlation_id: UUID


@dataclass(frozen=True, slots=True)
class ConfigurationRuntime:
    plugins: PluginCatalogAdministration
    profiles: ExtractionProfiles
    compatibility: ExtractionProfileCompatibility
    profile_defaults: ProjectProfileDefaults
    preflight: ExecutionPreflight
    preparation: ExecutionPreparation
    review: ExecutionConfigurationReview
    discovery_results: tuple[PluginDiscoveryResult, ...]


async def open_postgresql_configuration_runtime(
    bind: AsyncEngine | AsyncConnection,
    authorization: AuthorizationService,
    *,
    schema: str,
    revision: str,
    framework_version: str,
    discovery: StartupPluginDiscovery | None = None,
) -> ConfigurationRuntime:
    """Verify storage and, when configured, register plugins before exposing services."""
    storage = await open_postgresql_configuration_storage(
        bind, schema=schema, revision=revision
    )
    audit = PostgreSQLSecurityStore(bind)
    plugins = PluginCatalogAdministration(
        authorization, storage.plugins, audit, framework_version=framework_version
    )
    profiles = ExtractionProfiles(authorization, storage.profiles, audit)
    compatibility = ExtractionProfileCompatibility(
        profiles, storage.plugins, framework_version=framework_version
    )
    defaults = ProjectProfileDefaults(
        authorization, storage.profiles, audit, compatibility
    )
    preflight = ExecutionPreflight(
        authorization,
        PostgreSQLProjectPersistence(bind),
        audit,
        storage.plugins,
        profiles,
        defaults,
        framework_version=framework_version,
    )
    schemas = SchemaSnapshots(authorization, storage.schemas, audit)
    preparation = ExecutionPreparation(
        authorization, preflight, schemas, storage.configurations, audit
    )
    review = ExecutionConfigurationReview(authorization, storage.configurations, audit)
    results: tuple[PluginDiscoveryResult, ...] = ()
    if discovery is not None:
        source = LocalPluginDirectories(discovery.directories)
        results = await PluginDiscovery(source, plugins).discover(
            discovery.actor, correlation_id=discovery.correlation_id
        )
    return ConfigurationRuntime(
        plugins,
        profiles,
        compatibility,
        defaults,
        preflight,
        preparation,
        review,
        results,
    )
