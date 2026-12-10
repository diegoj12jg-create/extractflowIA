"""Open verified PostgreSQL repositories for operational research data."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from time import monotonic

from extractflowia.ports.artifacts import ArtifactCatalog
from extractflowia.ports.observability import (
    Component,
    OperationalEventType,
    OperationTelemetry,
    Severity,
)
from extractflowia.ports.persistence import (
    PersistenceUnavailable,
    ProjectPersistence,
    UnsupportedStorageCapabilities,
    VariableResultRepository,
)
from extractflowia.security.credentials import SecretAccess
from extractflowia.security.secrets import SecretManager

from .artifacts import PostgreSQLArtifactCatalog
from .connection import (
    PostgreSQLConnectionProfile,
    PostgreSQLVersionRange,
    create_postgresql_engine,
)
from .projects import PostgreSQLProjectPersistence
from .readiness import PostgreSQLNotReady, ReadinessIssue
from .variable_results import PostgreSQLVariableResultRepository


@dataclass(frozen=True, slots=True)
class ResearchStorage:
    projects: ProjectPersistence
    variable_results: VariableResultRepository
    artifacts: ArtifactCatalog


@asynccontextmanager
async def open_postgresql_research_storage(
    profile: PostgreSQLConnectionProfile,
    secrets: SecretManager,
    access: SecretAccess,
    *,
    revision: str,
    versions: PostgreSQLVersionRange | None = None,
    telemetry: OperationTelemetry | None = None,
) -> AsyncIterator[ResearchStorage]:
    """Expose repositories within the context after their workload checks pass."""
    engine = create_postgresql_engine(profile, secrets, access, versions=versions)
    started = monotonic()
    try:
        try:
            projects = await PostgreSQLProjectPersistence.open(
                engine, schema=profile.schema, revision=revision
            )
            results = await PostgreSQLVariableResultRepository.open(
                engine, schema=profile.schema, revision=revision
            )
            artifacts = await PostgreSQLArtifactCatalog.open(
                engine, schema=profile.schema, revision=revision
            )
        except PersistenceUnavailable as error:
            if telemetry is not None:
                incompatible = isinstance(error, UnsupportedStorageCapabilities) or (
                    isinstance(error, PostgreSQLNotReady)
                    and error.issue
                    not in {ReadinessIssue.CHECK_FAILED, ReadinessIssue.POOL_TIMEOUT}
                )
                telemetry.record(
                    OperationalEventType.STORAGE_INCOMPATIBLE
                    if incompatible
                    else OperationalEventType.STORAGE_UNAVAILABLE,
                    Severity.ERROR,
                    Component.STORAGE,
                    duration_ms=int((monotonic() - started) * 1000),
                )
            raise
        if telemetry is not None:
            telemetry.record(
                OperationalEventType.STORAGE_READY,
                Severity.INFO,
                Component.STORAGE,
                duration_ms=int((monotonic() - started) * 1000),
            )
        yield ResearchStorage(projects, results, artifacts)
    finally:
        await engine.dispose()
