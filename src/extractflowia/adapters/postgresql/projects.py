"""PostgreSQL implementations of the project repository transaction ports."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import cast
from uuid import UUID

from sqlalchemy import insert, select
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
    PersistenceConstraintViolation,
    PersistenceUnavailable,
    ProjectUnitOfWork,
)

from .readiness import (
    PostgreSQLNotReady,
    PostgreSQLReadinessRequirement,
    ReadinessIssue,
    RequiredTableAccess,
    TablePrivilege,
    require_postgresql_readiness,
)
from .schema import entities, projects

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
            ),
        )
        try:
            if isinstance(bind, AsyncEngine):
                async with bind.connect() as connection:
                    await require_postgresql_readiness(connection, requirement)
            else:
                await require_postgresql_readiness(bind, requirement)
        except SQLAlchemyError:
            # Pool and driver errors can contain connection details.
            pass
        else:
            return persistence
        raise PostgreSQLNotReady(ReadinessIssue.CHECK_FAILED)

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
        raise error


class _Projects:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, project: Project) -> None:
        await self._session.execute(
            insert(projects).values(
                id=project.id,
                name=project.name,
                description=project.description,
                created_at=project.created_at,
                updated_at=project.updated_at,
            )
        )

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

    async def get(self, project_id: ProjectId, entity_id: EntityId) -> Entity | None:
        result = await self._session.execute(
            select(entities).where(
                entities.c.id == entity_id, entities.c.project_id == project_id
            )
        )
        row = result.mappings().one_or_none()
        if row is None:
            return None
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
