"""PostgreSQL storage for session digests and typed security events."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime

from sqlalchemy import insert, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)
from sqlalchemy.sql.dml import Insert

from extractflowia.ports.persistence import PersistenceUnavailable
from extractflowia.security.audit import SecurityAuditEvent
from extractflowia.security.authorization import Principal, PrincipalKind
from extractflowia.security.sessions import SessionRecord

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import login_accounts, security_audit_events, sessions


class PostgreSQLSecurityStore:
    """Persist security records without accepting passwords or bearer tokens."""

    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("The security store requires PostgreSQL")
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
    ) -> "PostgreSQLSecurityStore":
        """Verify the PostgreSQL workload before exposing the store."""
        store = cls(bind)
        requirement = PostgreSQLReadinessRequirement(
            schema,
            revision,
            (
                RequiredTableAccess(
                    login_accounts.name,
                    frozenset({TablePrivilege.SELECT, TablePrivilege.UPDATE}),
                ),
                RequiredTableAccess(
                    sessions.name,
                    frozenset(
                        {
                            TablePrivilege.SELECT,
                            TablePrivilege.INSERT,
                            TablePrivilege.UPDATE,
                        }
                    ),
                ),
                RequiredTableAccess(
                    security_audit_events.name, frozenset({TablePrivilege.INSERT})
                ),
            ),
        )
        await check_postgresql_bind_readiness(bind, requirement)
        return store

    async def create(self, session: SessionRecord) -> None:
        async with self._transaction() as database:
            account = await database.scalar(
                select(login_accounts.c.active)
                .where(login_accounts.c.principal_id == session.principal.id)
                .with_for_update()
            )
            if account is not True:
                raise PersistenceUnavailable("Session requires an active login account")
            await database.execute(
                insert(sessions).values(
                    id=session.id,
                    principal_id=session.principal.id,
                    token_digest=session.token_digest,
                    issued_at=session.issued_at,
                    expires_at=session.expires_at,
                    revoked_at=session.revoked_at,
                )
            )

    async def find(self, digest: bytes) -> SessionRecord | None:
        async with self._transaction() as database:
            result = await database.execute(
                select(sessions).where(sessions.c.token_digest == digest)
            )
            row = result.mappings().one_or_none()
            if row is None:
                return None
            return SessionRecord(
                row["id"],
                Principal(row["principal_id"], PrincipalKind.USER),
                row["token_digest"],
                row["issued_at"],
                row["expires_at"],
                row["revoked_at"],
            )

    async def revoke(self, digest: bytes, revoked_at: datetime) -> None:
        async with self._transaction() as database:
            await database.execute(
                update(sessions)
                .where(
                    sessions.c.token_digest == digest, sessions.c.revoked_at.is_(None)
                )
                .values(revoked_at=revoked_at)
            )

    async def append(self, event: SecurityAuditEvent) -> None:
        async with self._transaction() as database:
            await database.execute(security_audit_insert(event))

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncSession]:
        try:
            async with self._sessions.begin() as database:
                yield database
        except SQLAlchemyError:
            # Raw database errors can carry protected values and connection details.
            pass
        else:
            return
        raise PersistenceUnavailable(
            "PostgreSQL security operation could not complete"
        ) from None


def security_audit_insert(event: SecurityAuditEvent) -> Insert:
    return insert(security_audit_events).values(
        id=event.id,
        occurred_at=event.occurred_at,
        action=event.action.value,
        outcome=event.outcome.value,
        correlation_id=event.correlation_id,
        actor_id=event.actor.id if event.actor is not None else None,
        actor_kind=event.actor.kind.value if event.actor is not None else None,
        resource_id=event.resource_id,
        credential_version=event.credential_version,
        previous_credential_version=event.previous_credential_version,
    )
