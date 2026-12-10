"""Transaction-scoped repositories for project and entity records."""

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from extractflowia.domain.entities import Entity, EntityGroup, Project
from extractflowia.domain.identity import (
    EntityGroupId,
    EntityId,
    ProjectId,
    VariableDefinitionRef,
    VariableResultId,
)
from extractflowia.domain.results import VariableResult
from extractflowia.security.authorization import Principal


class PersistenceUnavailable(RuntimeError):
    """The storage adapter cannot complete a transaction."""


class PersistenceConstraintViolation(ValueError):
    """The proposed write would violate a persistent invariant."""


class StorageCapability(StrEnum):
    TRANSACTIONS = "transactions"
    ATOMIC_UPDATES = "atomic_updates"
    UNIQUE_CONSTRAINTS = "unique_constraints"
    CONCURRENT_ACCESS = "concurrent_access"
    CONDITIONAL_WRITES = "conditional_writes"
    TASK_OWNERSHIP = "task_ownership"
    BUDGET_RESERVATIONS = "budget_reservations"
    ASYNCHRONOUS_ACCESS = "asynchronous_access"
    BULK_OPERATIONS = "bulk_operations"
    SCHEMA_MIGRATION = "schema_migration"
    BACKUP_AND_RESTORE = "backup_and_restore"
    ENCRYPTION = "encryption"
    REPLICATION = "replication"
    SHARED_ACCESS = "shared_access"


class UnsupportedStorageCapabilities(PersistenceUnavailable):
    def __init__(self, missing: frozenset[StorageCapability]) -> None:
        self.missing = missing
        names = ", ".join(sorted(missing))
        super().__init__(f"Storage does not support required capabilities ({names})")


def require_storage_capabilities(
    supported: frozenset[StorageCapability], required: frozenset[StorageCapability]
) -> None:
    """Reject an adapter that cannot provide every workload guarantee."""
    missing = required - supported
    if missing:
        raise UnsupportedStorageCapabilities(missing)


class ProjectRepository(Protocol):
    async def add(self, project: Project) -> None: ...
    async def get(self, project_id: ProjectId) -> Project | None: ...


@dataclass(frozen=True, slots=True)
class EntityPage:
    items: tuple[Entity, ...]
    next_cursor: EntityId | None


class EntityRepository(Protocol):
    async def add(self, entity: Entity) -> None: ...
    async def get(
        self, project_id: ProjectId, entity_id: EntityId
    ) -> Entity | None: ...

    async def existing_ids(
        self, project_id: ProjectId, entity_ids: frozenset[EntityId]
    ) -> frozenset[EntityId]: ...

    async def list_by_project(
        self, project_id: ProjectId, *, limit: int, after: EntityId | None = None
    ) -> EntityPage: ...


@dataclass(frozen=True, slots=True)
class ProjectUnitOfWork:
    projects: ProjectRepository
    entities: EntityRepository


class ProjectPersistence(Protocol):
    def transaction(self) -> AbstractAsyncContextManager[ProjectUnitOfWork]:
        """Commit the scope on success and roll it back on failure."""
        ...


@dataclass(frozen=True, slots=True)
class VariableResultPage:
    items: tuple[VariableResult, ...]
    next_cursor: VariableResultId | None


class VariableResultRepository(Protocol):
    async def add(self, project_id: ProjectId, result: VariableResult) -> None: ...
    async def get(
        self, project_id: ProjectId, result_id: VariableResultId
    ) -> VariableResult | None: ...

    async def list_for_definition(
        self,
        project_id: ProjectId,
        entity_id: EntityId,
        definition: VariableDefinitionRef,
        *,
        limit: int,
        after: VariableResultId | None = None,
    ) -> VariableResultPage:
        """Page within one scope in ascending result ID order."""
        ...


class EntityRegistrationOutcome(StrEnum):
    CREATED = "created"
    ALREADY_CREATED = "already_created"
    CONFLICT = "conflict"


class EntityRegistrationStore(Protocol):
    async def register(
        self, entity: Entity, *, actor: Principal, correlation_id: UUID
    ) -> EntityRegistrationOutcome:
        """Persist an entity and its mandatory audit event together."""
        ...

    async def update_entity(
        self,
        expected: Entity,
        replacement: Entity,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...


class ProjectRegistrationStore(Protocol):
    async def register_project(
        self, project: Project, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        """Create and audit a project, returning false for an identical retry."""
        ...

    async def update_project(
        self,
        expected: Project,
        replacement: Project,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...


class EntityGroupStore(Protocol):
    async def create(
        self, group: EntityGroup, *, actor: Principal, correlation_id: UUID
    ) -> bool: ...

    async def update(
        self,
        expected: EntityGroup,
        replacement: EntityGroup,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...

    async def get(
        self, project_id: ProjectId, group_id: EntityGroupId
    ) -> EntityGroup | None: ...

    async def list_members(
        self,
        project_id: ProjectId,
        group_id: EntityGroupId,
        *,
        limit: int,
        after: EntityId | None = None,
    ) -> EntityPage: ...
