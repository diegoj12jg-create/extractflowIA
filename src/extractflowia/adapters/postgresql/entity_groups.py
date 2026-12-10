"""Persist project-scoped entity group membership and audit creation atomically."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import and_, delete, insert, select, update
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
    EntityPage,
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authorization import Principal

from .projects import _entity
from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import entities, entity_group_members, entity_groups, security_audit_events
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
        cls,
        bind: AsyncEngine | AsyncConnection,
        *,
        schema: str,
        revision: str,
        editing: bool = False,
        browse_members: bool = False,
    ) -> "PostgreSQLEntityGroups":
        store = cls(bind)
        access = frozenset({TablePrivilege.SELECT, TablePrivilege.INSERT})
        member_access = (
            (RequiredTableAccess(entities.name, frozenset({TablePrivilege.SELECT})),)
            if browse_members
            else ()
        )
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        entity_groups.name,
                        access | {TablePrivilege.UPDATE} if editing else access,
                    ),
                    RequiredTableAccess(
                        entity_group_members.name,
                        access | {TablePrivilege.DELETE} if editing else access,
                    ),
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.INSERT})
                    ),
                    *member_access,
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
                await _insert_members(session, group, group.members)
                await _audit_change(
                    session,
                    group.id,
                    SecurityAction.CREATE_ENTITY_GROUP,
                    actor,
                    correlation_id,
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Entity group creation could not complete"
            ) from None

    async def update(
        self,
        expected: EntityGroup,
        replacement: EntityGroup,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        if (
            expected.id != replacement.id
            or expected.project_id != replacement.project_id
        ):
            raise ValueError("Group updates must preserve project and identity")
        if expected == replacement:
            return False
        scope = (
            entity_groups.c.project_id == expected.project_id,
            entity_groups.c.id == expected.id,
        )
        try:
            async with self._sessions.begin() as session:
                locked = await session.scalar(
                    select(entity_groups.c.id).where(*scope).with_for_update()
                )
                if (
                    locked is None
                    or await _get(session, expected.project_id, expected.id) != expected
                ):
                    return False
                removed = expected.members - replacement.members
                if removed:
                    await session.execute(
                        delete(entity_group_members).where(
                            entity_group_members.c.project_id == expected.project_id,
                            entity_group_members.c.group_id == expected.id,
                            entity_group_members.c.entity_id.in_(removed),
                        )
                    )
                await _insert_members(
                    session, replacement, replacement.members - expected.members
                )
                await session.execute(
                    update(entity_groups).where(*scope).values(name=replacement.name)
                )
                await _audit_change(
                    session,
                    replacement.id,
                    SecurityAction.UPDATE_ENTITY_GROUP,
                    actor,
                    correlation_id,
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Entity group update could not complete"
            ) from None

    async def get(
        self, project_id: ProjectId, group_id: EntityGroupId
    ) -> EntityGroup | None:
        try:
            async with self._sessions.begin() as session:
                return await _get(session, project_id, group_id)
        except SQLAlchemyError:
            raise PersistenceUnavailable("Entity group could not be read") from None

    async def list_members(
        self,
        project_id: ProjectId,
        group_id: EntityGroupId,
        *,
        limit: int,
        after: EntityId | None = None,
    ) -> EntityPage:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Entity page limit must be between 1 and 1000")
        membership = entity_group_members.c
        query = (
            select(entities)
            .join(
                entity_group_members,
                and_(
                    membership.project_id == entities.c.project_id,
                    membership.entity_id == entities.c.id,
                ),
            )
            .where(membership.project_id == project_id, membership.group_id == group_id)
        )
        if after is not None:
            query = query.where(membership.entity_id > after)
        try:
            async with self._sessions.begin() as session:
                result = await session.execute(
                    query.order_by(membership.entity_id).limit(limit + 1)
                )
                rows = result.mappings().all()
                items = tuple(_entity(row) for row in rows[:limit])
                return EntityPage(items, items[-1].id if len(rows) > limit else None)
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Entity group members could not be read"
            ) from None


async def _insert_members(
    session: AsyncSession, group: EntityGroup, members: frozenset[EntityId]
) -> None:
    if not members:
        return
    try:
        await session.execute(
            insert(entity_group_members),
            [
                {
                    "project_id": group.project_id,
                    "group_id": group.id,
                    "entity_id": member,
                }
                for member in sorted(members)
            ],
        )
    except IntegrityError:
        raise PersistenceConstraintViolation(
            "An entity group member is outside the project or missing"
        ) from None


async def _audit_change(
    session: AsyncSession,
    group_id: EntityGroupId,
    action: SecurityAction,
    actor: Principal,
    correlation_id: UUID,
) -> None:
    await session.execute(
        security_audit_insert(
            SecurityAuditEvent(
                uuid4(),
                datetime.now(UTC),
                action,
                AuditOutcome.APPROVED,
                correlation_id,
                actor,
                group_id,
            )
        )
    )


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
