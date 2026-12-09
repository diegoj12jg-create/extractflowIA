"""Transaction-scoped repositories for project and entity records."""

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Protocol

from extractflowia.domain.entities import Entity, Project
from extractflowia.domain.identity import EntityId, ProjectId


class PersistenceUnavailable(RuntimeError):
    """The storage adapter cannot complete a transaction."""


class PersistenceConstraintViolation(ValueError):
    """The proposed write would violate a persistent invariant."""


class ProjectRepository(Protocol):
    async def add(self, project: Project) -> None: ...
    async def get(self, project_id: ProjectId) -> Project | None: ...


class EntityRepository(Protocol):
    async def add(self, entity: Entity) -> None: ...
    async def get(
        self, project_id: ProjectId, entity_id: EntityId
    ) -> Entity | None: ...


@dataclass(frozen=True, slots=True)
class ProjectUnitOfWork:
    projects: ProjectRepository
    entities: EntityRepository


class ProjectPersistence(Protocol):
    def transaction(self) -> AbstractAsyncContextManager[ProjectUnitOfWork]:
        """Commit the scope on success and roll it back on failure."""
        ...
