"""Coordinate durable artifact retention guards and audited retirement."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import (
    ArtifactHoldKind,
    ArtifactId,
    ArtifactReference,
    ArtifactRetained,
)
from extractflowia.ports.persistence import PersistenceUnavailable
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
    artifact_holds,
    artifact_purges,
    artifact_records,
    security_audit_events,
)
from .security import security_audit_insert


class PostgreSQLArtifactRetention:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Artifact retention requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLArtifactRetention":
        """Verify storage access for holds, retirement, purge and auditing."""
        retention = cls(bind)
        read_update = frozenset({TablePrivilege.SELECT, TablePrivilege.UPDATE})
        read_insert_update = read_update | {TablePrivilege.INSERT}
        requirement = PostgreSQLReadinessRequirement(
            schema,
            revision,
            (
                RequiredTableAccess(artifact_records.name, read_update),
                RequiredTableAccess(artifact_holds.name, read_insert_update),
                RequiredTableAccess(artifact_purges.name, read_insert_update),
                RequiredTableAccess(
                    security_audit_events.name, frozenset({TablePrivilege.INSERT})
                ),
            ),
        )
        await check_postgresql_bind_readiness(bind, requirement)
        return retention

    async def hold(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        holder_id: UUID,
        kind: ArtifactHoldKind,
    ) -> bool:
        """Record an active dependency from a trusted execution or recovery service."""
        async with self._transaction() as database:
            if not await self._lock_available(database, project_id, artifact_id):
                return False
            result = await database.scalar(
                insert(artifact_holds)
                .values(artifact_id=artifact_id, holder_id=holder_id, kind=kind.value)
                .on_conflict_do_update(
                    index_elements=[
                        artifact_holds.c.artifact_id,
                        artifact_holds.c.holder_id,
                        artifact_holds.c.kind,
                    ],
                    set_={"released_at": None},
                    where=artifact_holds.c.released_at.is_not(None),
                )
                .returning(artifact_holds.c.artifact_id)
            )
            return result is not None

    async def release(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        holder_id: UUID,
        kind: ArtifactHoldKind,
    ) -> bool:
        """Close only the specific dependency that the trusted caller owns."""
        async with self._transaction() as database:
            if not await self._lock_available(database, project_id, artifact_id):
                return False
            result = await database.scalar(
                update(artifact_holds)
                .where(
                    artifact_holds.c.artifact_id == artifact_id,
                    artifact_holds.c.holder_id == holder_id,
                    artifact_holds.c.kind == kind.value,
                    artifact_holds.c.released_at.is_(None),
                )
                .values(released_at=func.statement_timestamp())
                .returning(artifact_holds.c.artifact_id)
            )
            return result is not None

    async def retire(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        """Retire metadata and record the audit event without removing stored content."""
        async with self._transaction() as database:
            if not await self._lock_available(database, project_id, artifact_id):
                return False
            protected = await database.scalar(
                select(artifact_holds.c.artifact_id)
                .where(
                    artifact_holds.c.artifact_id == artifact_id,
                    artifact_holds.c.released_at.is_(None),
                )
                .limit(1)
            )
            if protected is not None:
                raise ArtifactRetained("Artifact has an active retention hold")
            await database.execute(
                update(artifact_records)
                .where(artifact_records.c.id == artifact_id)
                .values(
                    retired_at=func.greatest(
                        func.statement_timestamp(), artifact_records.c.created_at
                    )
                )
            )
            await database.execute(
                security_audit_insert(
                    SecurityAuditEvent(
                        uuid4(),
                        datetime.now(UTC),
                        SecurityAction.RETIRE_ARTIFACT,
                        AuditOutcome.APPROVED,
                        correlation_id,
                        actor,
                        artifact_id,
                    )
                )
            )
            return True

    async def begin_purge(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        store_name: str,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> ArtifactReference | None:
        async with self._transaction() as database:
            result = await database.execute(
                select(artifact_records.c.size_bytes, artifact_records.c.sha256)
                .where(
                    artifact_records.c.id == artifact_id,
                    artifact_records.c.project_id == project_id,
                    artifact_records.c.store_name == store_name,
                    artifact_records.c.retired_at.is_not(None),
                    artifact_records.c.sha256.is_not(None),
                    ~select(artifact_holds.c.artifact_id)
                    .where(
                        artifact_holds.c.artifact_id == artifact_id,
                        artifact_holds.c.released_at.is_(None),
                    )
                    .exists(),
                )
                .with_for_update()
            )
            row = result.one_or_none()
            if row is None:
                return None
            state = await database.execute(
                select(artifact_purges.c.completed_at).where(
                    artifact_purges.c.artifact_id == artifact_id
                )
            )
            existing = state.one_or_none()
            if existing is not None:
                if existing.completed_at is not None:
                    return None
            else:
                await database.execute(
                    insert(artifact_purges).values(
                        artifact_id=artifact_id, requested_at=func.statement_timestamp()
                    )
                )
                await self._audit_purge(
                    database,
                    SecurityAction.REQUEST_ARTIFACT_PURGE,
                    artifact_id,
                    actor,
                    correlation_id,
                )
            return ArtifactReference(artifact_id, row.size_bytes, row.sha256)

    async def finish_purge(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        store_name: str,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        async with self._transaction() as database:
            completed = await database.scalar(
                update(artifact_purges)
                .where(
                    artifact_purges.c.artifact_id == artifact_id,
                    artifact_purges.c.completed_at.is_(None),
                    select(artifact_records.c.id)
                    .where(
                        artifact_records.c.id == artifact_id,
                        artifact_records.c.project_id == project_id,
                        artifact_records.c.store_name == store_name,
                        artifact_records.c.retired_at.is_not(None),
                    )
                    .exists(),
                )
                .values(
                    completed_at=func.greatest(
                        func.statement_timestamp(), artifact_purges.c.requested_at
                    )
                )
                .returning(artifact_purges.c.artifact_id)
            )
            if completed is None:
                return False
            await self._audit_purge(
                database,
                SecurityAction.COMPLETE_ARTIFACT_PURGE,
                artifact_id,
                actor,
                correlation_id,
            )
            return True

    @staticmethod
    async def _audit_purge(
        database: AsyncSession,
        action: SecurityAction,
        artifact_id: ArtifactId,
        actor: Principal,
        correlation_id: UUID,
    ) -> None:
        await database.execute(
            security_audit_insert(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    action,
                    AuditOutcome.APPROVED,
                    correlation_id,
                    actor,
                    artifact_id,
                )
            )
        )

    @staticmethod
    async def _lock_available(
        database: AsyncSession, project_id: ProjectId, artifact_id: ArtifactId
    ) -> bool:
        key = await database.scalar(
            select(artifact_records.c.id)
            .where(
                artifact_records.c.id == artifact_id,
                artifact_records.c.project_id == project_id,
                artifact_records.c.sha256.is_not(None),
                artifact_records.c.retired_at.is_(None),
            )
            .with_for_update()
        )
        return key is not None

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncSession]:
        try:
            async with self._sessions.begin() as database:
                yield database
        except SQLAlchemyError:
            pass
        else:
            return
        raise PersistenceUnavailable(
            "PostgreSQL artifact retention could not complete"
        ) from None
