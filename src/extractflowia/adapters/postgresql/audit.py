"""Read immutable security audit events with a bounded PostgreSQL query."""

from uuid import UUID

from sqlalchemy import RowMapping, select, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, async_sessionmaker

from extractflowia.ports.persistence import PersistenceUnavailable
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditCursor,
    SecurityAuditEvent,
    SecurityAuditPage,
)
from extractflowia.security.authorization import Principal, PrincipalKind

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import security_audit_events


class PostgreSQLSecurityAuditReader:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("The security audit reader requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLSecurityAuditReader":
        reader = cls(bind)
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.SELECT})
                    ),
                ),
            ),
        )
        return reader

    async def list_by_correlation(
        self,
        correlation_id: UUID,
        *,
        limit: int,
        after: SecurityAuditCursor | None = None,
    ) -> SecurityAuditPage:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Security audit page limit must be between 1 and 1000")
        columns = security_audit_events.c
        query = select(security_audit_events).where(
            columns.correlation_id == correlation_id
        )
        if after is not None:
            query = query.where(
                tuple_(columns.occurred_at, columns.id)
                > tuple_(after.occurred_at, after.event_id)
            )
        try:
            async with self._sessions.begin() as connection:
                result = await connection.execute(
                    query.order_by(columns.occurred_at, columns.id).limit(limit + 1)
                )
                rows = result.mappings().all()
                events = tuple(_from_row(row) for row in rows[:limit])
        except (SQLAlchemyError, ValueError, TypeError):
            raise PersistenceUnavailable(
                "Security audit records could not be read"
            ) from None

        cursor = None
        if len(rows) > limit:
            last = events[-1]
            cursor = SecurityAuditCursor(last.occurred_at, last.id)
        return SecurityAuditPage(events, cursor)


def _from_row(row: RowMapping) -> SecurityAuditEvent:
    actor = (
        Principal(row["actor_id"], PrincipalKind(row["actor_kind"]))
        if row["actor_id"] is not None
        else None
    )
    return SecurityAuditEvent(
        id=row["id"],
        occurred_at=row["occurred_at"],
        action=SecurityAction(row["action"]),
        outcome=AuditOutcome(row["outcome"]),
        correlation_id=row["correlation_id"],
        actor=actor,
        resource_id=row["resource_id"],
        credential_version=row["credential_version"],
        previous_credential_version=row["previous_credential_version"],
    )
