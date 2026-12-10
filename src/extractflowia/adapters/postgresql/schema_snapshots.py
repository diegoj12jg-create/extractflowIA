"""Persist immutable extraction schema snapshots with project isolation."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import Select, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, async_sessionmaker

from extractflowia.adapters.schema_snapshot import (
    InvalidSchemaSnapshot,
    export_schema_snapshot,
    replay_schema_snapshot,
)
from extractflowia.application.schema_compiler import UnifiedSchema
from extractflowia.domain.identity import ProjectId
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
from .schema import extraction_schema_snapshots, security_audit_events
from .security import security_audit_insert


class PostgreSQLSchemaSnapshots:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Schema snapshot storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLSchemaSnapshots":
        store = cls(bind)
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        extraction_schema_snapshots.name,
                        frozenset({TablePrivilege.SELECT, TablePrivilege.INSERT}),
                    ),
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.INSERT})
                    ),
                ),
            ),
        )
        return store

    async def save(
        self,
        project_id: ProjectId,
        schema: UnifiedSchema,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        payload = export_schema_snapshot(schema)
        columns = extraction_schema_snapshots.c
        query = (
            insert(extraction_schema_snapshots)
            .values(
                project_id=project_id, integrity_id=schema.integrity_id, payload=payload
            )
            .on_conflict_do_nothing(
                index_elements=[columns.project_id, columns.integrity_id]
            )
            .returning(columns.integrity_id)
        )
        try:
            async with self._sessions.begin() as session:
                if await session.scalar(query) is None:
                    stored = await session.scalar(
                        _payload_query(project_id, schema.integrity_id)
                    )
                    if stored != payload:
                        raise PersistenceUnavailable(
                            "Stored snapshot does not match its integrity ID"
                        )
                    return False
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.SAVE_SCHEMA_SNAPSHOT,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            project_id,
                        )
                    )
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable("Schema snapshot could not be saved") from None

    async def get(
        self, project_id: ProjectId, integrity_id: str
    ) -> UnifiedSchema | None:
        try:
            async with self._sessions.begin() as session:
                payload = await session.scalar(_payload_query(project_id, integrity_id))
            return (
                replay_schema_snapshot(payload, expected_integrity_id=integrity_id)
                if payload is not None
                else None
            )
        except (SQLAlchemyError, InvalidSchemaSnapshot):
            raise PersistenceUnavailable("Schema snapshot could not be read") from None


def _payload_query(project_id: ProjectId, integrity_id: str) -> Select[bytes]:
    columns = extraction_schema_snapshots.c
    return select(columns.payload).where(
        columns.project_id == project_id, columns.integrity_id == integrity_id
    )
