"""PostgreSQL implementations of the project repository transaction ports."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, func, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.entities import Entity, ExternalIdentifier, Project
from extractflowia.domain.identity import EntityId, ProjectId
from extractflowia.ports.persistence import (
    EntityPage,
    EntityRegistrationOutcome,
    PersistenceConstraintViolation,
    PersistenceUnavailable,
    ProjectUnitOfWork,
    StorageCapability,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authorization import Principal

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import (
    entities,
    entity_external_identities,
    projects,
    security_audit_events,
)
from .security import security_audit_insert

_PROJECT_PRIVILEGES = frozenset({TablePrivilege.SELECT, TablePrivilege.INSERT})


class PostgreSQLProjectPersistence:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("The operational persistence adapter requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLProjectPersistence":
        """Verify storage before exposing the project and entity repositories."""
        persistence = cls(bind)
        requirement = PostgreSQLReadinessRequirement(
            schema,
            revision,
            (
                RequiredTableAccess(projects.name, _PROJECT_PRIVILEGES),
                RequiredTableAccess(entities.name, _PROJECT_PRIVILEGES),
                RequiredTableAccess(
                    entity_external_identities.name, frozenset({TablePrivilege.INSERT})
                ),
            ),
            capabilities=frozenset(
                {StorageCapability.TRANSACTIONS, StorageCapability.ASYNCHRONOUS_ACCESS}
            ),
        )
        await check_postgresql_bind_readiness(bind, requirement)
        return persistence

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[ProjectUnitOfWork]:
        error: Exception
        try:
            async with self._sessions.begin() as session:
                yield ProjectUnitOfWork(_Projects(session), _Entities(session))
        except IntegrityError:
            error = PersistenceConstraintViolation(
                "Project or entity constraint rejected the write"
            )
        except SQLAlchemyError:
            error = PersistenceUnavailable("PostgreSQL transaction could not complete")
        else:
            return
        raise error from None


class PostgreSQLProjectRegistration:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Project registration requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls,
        bind: AsyncEngine | AsyncConnection,
        *,
        schema: str,
        revision: str,
        editing: bool = False,
    ) -> "PostgreSQLProjectRegistration":
        registration = cls(bind)
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        projects.name,
                        _PROJECT_PRIVILEGES | {TablePrivilege.UPDATE}
                        if editing
                        else _PROJECT_PRIVILEGES,
                    ),
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.INSERT})
                    ),
                ),
            ),
        )
        return registration

    async def register_project(
        self, project: Project, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        statement = (
            postgres_insert(projects)
            .values(**_project_values(project))
            .on_conflict_do_nothing(index_elements=[projects.c.id])
            .returning(projects.c.id)
        )
        try:
            async with self._sessions.begin() as session:
                created = await session.scalar(statement)
                if created is None:
                    existing = await _Projects(session).get(project.id)
                    if (
                        existing is not None
                        and existing.name == project.name
                        and existing.description == project.description
                    ):
                        return False
                    raise PersistenceConstraintViolation(
                        "Project identity already exists"
                    )
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.CREATE_PROJECT,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            project.id,
                        )
                    )
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Project registration could not complete"
            ) from None

    async def update_project(
        self,
        expected: Project,
        replacement: Project,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        if (
            replacement.id != expected.id
            or replacement.created_at != expected.created_at
        ):
            raise ValueError("Project updates must preserve identity and creation time")
        if (
            replacement.name == expected.name
            and replacement.description == expected.description
        ):
            return False
        columns = projects.c
        statement = (
            update(projects)
            .where(
                columns.id == expected.id,
                columns.created_at == expected.created_at,
                columns.updated_at == expected.updated_at,
                columns.name == expected.name,
                columns.description == expected.description,
            )
            .values(
                name=replacement.name,
                description=replacement.description,
                updated_at=func.greatest(
                    func.statement_timestamp(),
                    columns.updated_at + text("INTERVAL '1 microsecond'"),
                ),
            )
            .returning(columns.id)
        )
        try:
            async with self._sessions.begin() as session:
                changed = await session.scalar(statement)
                if changed is None:
                    return False
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.UPDATE_PROJECT,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            expected.id,
                        )
                    )
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable("Project update could not complete") from None


class PostgreSQLEntityRegistration:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Entity registration requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls,
        bind: AsyncEngine | AsyncConnection,
        *,
        schema: str,
        revision: str,
        editing: bool = False,
    ) -> "PostgreSQLEntityRegistration":
        registration = cls(bind)
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        entities.name,
                        _PROJECT_PRIVILEGES | {TablePrivilege.UPDATE}
                        if editing
                        else _PROJECT_PRIVILEGES,
                    ),
                    RequiredTableAccess(
                        entity_external_identities.name,
                        frozenset({TablePrivilege.INSERT}),
                    ),
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.INSERT})
                    ),
                ),
            ),
        )
        return registration

    async def register(
        self, entity: Entity, *, actor: Principal, correlation_id: UUID
    ) -> EntityRegistrationOutcome:
        try:
            async with self._sessions.begin() as session:
                repository = _Entities(session)
                existing = await repository.get(entity.project_id, entity.id)
                if existing is not None:
                    return _existing_registration(entity, existing)
                try:
                    await repository.add(entity)
                except IntegrityError:
                    raise _EntityRegistrationConflict from None
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.REGISTER_ENTITY,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            entity.id,
                        )
                    )
                )
                return EntityRegistrationOutcome.CREATED
        except _EntityRegistrationConflict:
            # A concurrent retry may have committed the exact same registration.
            return await self._resolve_conflict(entity)
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Entity registration could not complete"
            ) from None

    async def update_entity(
        self,
        expected: Entity,
        replacement: Entity,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        if (
            expected.id != replacement.id
            or expected.project_id != replacement.project_id
            or expected.created_at != replacement.created_at
            or expected.external_ids != replacement.external_ids
        ):
            raise ValueError(
                "Entity metadata updates must preserve identity, project and creation time"
            )
        if (
            expected.name == replacement.name
            and expected.entity_type == replacement.entity_type
            and expected.aliases == replacement.aliases
        ):
            return False
        columns = entities.c
        statement = (
            update(entities)
            .where(
                columns.project_id == expected.project_id,
                columns.id == expected.id,
                columns.updated_at == expected.updated_at,
                columns.created_at == expected.created_at,
            )
            .values(
                name=replacement.name,
                entity_type=replacement.entity_type,
                aliases=list(replacement.aliases),
                updated_at=func.greatest(
                    func.statement_timestamp(),
                    columns.updated_at + text("INTERVAL '1 microsecond'"),
                ),
            )
            .returning(columns.id)
        )
        try:
            async with self._sessions.begin() as session:
                changed = await session.scalar(statement)
                if changed is None:
                    return False
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.UPDATE_ENTITY,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            expected.id,
                        )
                    )
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable("Entity update could not complete") from None

    async def _resolve_conflict(self, entity: Entity) -> EntityRegistrationOutcome:
        try:
            async with self._sessions.begin() as session:
                existing = await _Entities(session).get(entity.project_id, entity.id)
                if existing is not None:
                    return _existing_registration(entity, existing)
                return EntityRegistrationOutcome.CONFLICT
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Entity registration could not be verified"
            ) from None


class _EntityRegistrationConflict(Exception):
    """Roll back the entity write before resolving a conflicting claim."""


def _existing_registration(
    entity: Entity, existing: Entity
) -> EntityRegistrationOutcome:
    if (
        existing.name == entity.name
        and existing.entity_type == entity.entity_type
        and existing.aliases == entity.aliases
        and existing.external_ids == entity.external_ids
    ):
        return EntityRegistrationOutcome.ALREADY_CREATED
    return EntityRegistrationOutcome.CONFLICT


class _Projects:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, project: Project) -> None:
        await self._session.execute(insert(projects).values(**_project_values(project)))

    async def get(self, project_id: ProjectId) -> Project | None:
        result = await self._session.execute(
            select(projects).where(projects.c.id == project_id)
        )
        row = result.mappings().one_or_none()
        if row is None:
            return None
        return Project(
            ProjectId(cast(UUID, row["id"])),
            row["name"],
            row["created_at"],
            row["updated_at"],
            row["description"],
        )


def _project_values(project: Project) -> dict[str, UUID | str | datetime]:
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "created_at": project.created_at,
        "updated_at": project.updated_at,
    }


class _Entities:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, entity: Entity) -> None:
        await self._session.execute(
            insert(entities).values(
                id=entity.id,
                project_id=entity.project_id,
                name=entity.name,
                entity_type=entity.entity_type,
                created_at=entity.created_at,
                updated_at=entity.updated_at,
                aliases=list(entity.aliases),
                external_ids=[
                    {"namespace": external.namespace, "value": external.value}
                    for external in entity.external_ids
                ],
            )
        )

        identities = {(item.namespace, item.value) for item in entity.external_ids}
        if identities:
            await self._session.execute(
                insert(entity_external_identities),
                [
                    {
                        "project_id": entity.project_id,
                        "entity_id": entity.id,
                        "namespace_digest": sha256(namespace.encode("utf-8")).digest(),
                        "value_digest": sha256(value.encode("utf-8")).digest(),
                    }
                    for namespace, value in sorted(identities)
                ],
            )

    async def get(self, project_id: ProjectId, entity_id: EntityId) -> Entity | None:
        result = await self._session.execute(
            select(entities).where(
                entities.c.id == entity_id, entities.c.project_id == project_id
            )
        )
        row = result.mappings().one_or_none()
        return _entity(row) if row is not None else None

    async def existing_ids(
        self, project_id: ProjectId, entity_ids: frozenset[EntityId]
    ) -> frozenset[EntityId]:
        if not entity_ids:
            return frozenset()
        result = await self._session.execute(
            select(entities.c.id).where(
                entities.c.project_id == project_id, entities.c.id.in_(entity_ids)
            )
        )
        return frozenset(EntityId(row.id) for row in result)

    async def list_by_project(
        self, project_id: ProjectId, *, limit: int, after: EntityId | None = None
    ) -> EntityPage:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Entity page limit must be between 1 and 1000")
        query = select(entities).where(entities.c.project_id == project_id)
        if after is not None:
            query = query.where(entities.c.id > after)
        result = await self._session.execute(
            query.order_by(entities.c.id).limit(limit + 1)
        )
        rows = result.mappings().all()
        items = tuple(_entity(row) for row in rows[:limit])
        return EntityPage(items, items[-1].id if len(rows) > limit else None)


def _entity(row: RowMapping) -> Entity:
    external_ids = cast(list[dict[str, str]], row["external_ids"])
    return Entity(
        EntityId(cast(UUID, row["id"])),
        ProjectId(cast(UUID, row["project_id"])),
        row["name"],
        row["entity_type"],
        row["created_at"],
        row["updated_at"],
        tuple(row["aliases"]),
        tuple(
            ExternalIdentifier(item["namespace"], item["value"])
            for item in external_ids
        ),
    )
