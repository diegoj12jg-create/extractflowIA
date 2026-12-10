"""PostgreSQL role grant reads, audited grants and logical revocations."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.identity import ProjectId
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authorization import (
    AccessScope,
    Principal,
    RoleGrant,
    ScopeKind,
)

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import role_grants, security_audit_events
from .security import security_audit_insert


class PostgreSQLRoleGrantStore:
    """Store grants from an authorized administrator and expose only active grants."""

    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("The role grant store requires PostgreSQL")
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
    ) -> "PostgreSQLRoleGrantStore":
        """Verify the PostgreSQL workload before exposing the store."""
        store = cls(bind)
        requirement = PostgreSQLReadinessRequirement(
            schema,
            revision,
            (
                RequiredTableAccess(
                    role_grants.name,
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

    async def for_principal(self, principal: Principal) -> tuple[RoleGrant, ...]:
        async with self._transaction() as database:
            result = await database.execute(
                select(role_grants.c.role_name, role_grants.c.project_id).where(
                    role_grants.c.principal_id == principal.id,
                    role_grants.c.principal_kind == principal.kind.value,
                    role_grants.c.revoked_at.is_(None),
                )
            )
            return tuple(
                RoleGrant(
                    principal,
                    row.role_name,
                    AccessScope(ScopeKind.PROJECT, ProjectId(row.project_id))
                    if row.project_id is not None
                    else AccessScope(ScopeKind.PLATFORM),
                )
                for row in result
            )

    async def grant(
        self, grant: RoleGrant, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        async with self._transaction() as database:
            columns = [
                role_grants.c.principal_kind,
                role_grants.c.principal_id,
                role_grants.c.role_name,
            ]
            active = role_grants.c.revoked_at.is_(None)
            if grant.scope.kind is ScopeKind.PLATFORM:
                constraint = active & role_grants.c.project_id.is_(None)
            else:
                columns.append(role_grants.c.project_id)
                constraint = active & role_grants.c.project_id.is_not(None)
            grant_id = await database.scalar(
                insert(role_grants)
                .values(
                    id=uuid4(),
                    principal_id=grant.principal.id,
                    principal_kind=grant.principal.kind.value,
                    role_name=grant.role_name,
                    project_id=grant.scope.project_id,
                    granted_at=func.statement_timestamp(),
                )
                .on_conflict_do_nothing(index_elements=columns, index_where=constraint)
                .returning(role_grants.c.id)
            )
            if grant_id is None:
                return False
            await self._audit(
                database, grant_id, actor, correlation_id, SecurityAction.GRANT_ROLE
            )
            return True

    async def revoke(
        self, grant: RoleGrant, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        async with self._transaction() as database:
            grant_id = await database.scalar(
                update(role_grants)
                .where(
                    role_grants.c.principal_id == grant.principal.id,
                    role_grants.c.principal_kind == grant.principal.kind.value,
                    role_grants.c.role_name == grant.role_name,
                    role_grants.c.project_id.is_not_distinct_from(
                        grant.scope.project_id
                    ),
                    role_grants.c.revoked_at.is_(None),
                )
                .values(
                    revoked_at=func.greatest(
                        func.statement_timestamp(), role_grants.c.granted_at
                    )
                )
                .returning(role_grants.c.id)
            )
            if grant_id is None:
                return False
            await self._audit(
                database, grant_id, actor, correlation_id, SecurityAction.REVOKE_ROLE
            )
            return True

    @staticmethod
    async def _audit(
        database: AsyncSession,
        grant_id: UUID,
        actor: Principal,
        correlation_id: UUID,
        action: SecurityAction,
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
                    grant_id,
                )
            )
        )

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncSession]:
        error: Exception
        try:
            async with self._sessions.begin() as database:
                yield database
        except IntegrityError:
            error = PersistenceConstraintViolation("PostgreSQL rejected a role grant")
        except SQLAlchemyError:
            error = PersistenceUnavailable(
                "PostgreSQL role grant operation could not complete"
            )
        else:
            return
        raise error from None
