"""Open verified PostgreSQL repositories for operational research data."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from extractflowia.ports.artifacts import ArtifactCatalog
from extractflowia.ports.persistence import ProjectPersistence, VariableResultRepository
from extractflowia.security.credentials import SecretAccess
from extractflowia.security.secrets import SecretManager

from .artifacts import PostgreSQLArtifactCatalog
from .connection import (
    PostgreSQLConnectionProfile,
    PostgreSQLVersionRange,
    create_postgresql_engine,
)
from .projects import PostgreSQLProjectPersistence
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
) -> AsyncIterator[ResearchStorage]:
    """Expose repositories within the context after their workload checks pass."""
    engine = create_postgresql_engine(profile, secrets, access, versions=versions)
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
        yield ResearchStorage(projects, results, artifacts)
    finally:
        await engine.dispose()
