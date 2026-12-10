"""Persist project-scoped entity group membership and audit creation atomically."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import and_, insert, select
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.entities import EntityGroup
from extractflowia.domain.identity import EntityGroupId, EntityId, ProjectId
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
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
from .schema import entity_group_members, entity_groups, security_audit_events
from .security import security_audit_insert


class PostgreSQLEntityGroups:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Entity group storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLEntityGroups":
        store = cls(bind)
        access = frozenset({TablePrivilege.SELECT, TablePrivilege.INSERT})
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(entity_groups.name, access),
                    RequiredTableAccess(entity_group_members.name, access),
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.INSERT})
                    ),
                ),
            ),
        )
        return store

    async def create(
        self, group: EntityGroup, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        statement = (
            postgres_insert(entity_groups)
            .values(id=group.id, project_id=group.project_id, name=group.name)
            .on_conflict_do_nothing(index_elements=[entity_groups.c.id])
            .returning(entity_groups.c.id)
        )
        try:
            async with self._sessions.begin() as session:
                created = await session.scalar(statement)
                if created is None:
                    if await _get(session, group.project_id, group.id) == group:
                        return False
                    raise PersistenceConstraintViolation(
                        "Entity group identity already exists"
                    )
                if group.members:
                    try:
                        await session.execute(
                            insert(entity_group_members),
                            [
                                {
                                    "project_id": group.project_id,
                                    "group_id": group.id,
                                    "entity_id": member,
                                }
                                for member in sorted(group.members)
                            ],
                        )
                    except IntegrityError:
                        raise PersistenceConstraintViolation(
                            "An entity group member is outside the project or missing"
                        ) from None
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.CREATE_ENTITY_GROUP,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            group.id,
                        )
                    )
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Entity group creation could not complete"
            ) from None

    async def get(
        self, project_id: ProjectId, group_id: EntityGroupId
    ) -> EntityGroup | None:
        try:
            async with self._sessions.begin() as session:
                return await _get(session, project_id, group_id)
        except SQLAlchemyError:
            raise PersistenceUnavailable("Entity group could not be read") from None


async def _get(
    session: AsyncSession, project_id: ProjectId, group_id: EntityGroupId
) -> EntityGroup | None:
    result = await session.execute(
        select(entity_groups.c.name, entity_group_members.c.entity_id)
        .outerjoin(
            entity_group_members,
            and_(
                entity_group_members.c.project_id == entity_groups.c.project_id,
                entity_group_members.c.group_id == entity_groups.c.id,
            ),
        )
        .where(entity_groups.c.project_id == project_id, entity_groups.c.id == group_id)
    )
    rows = result.all()
    if not rows:
        return None
    return EntityGroup(
        group_id,
        project_id,
        rows[0].name,
        frozenset(EntityId(row.entity_id) for row in rows if row.entity_id is not None),
    )
