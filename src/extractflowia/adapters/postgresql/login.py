"""Store account verifiers and enforce shared login attempt limits."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import digest
from uuid import UUID, uuid4

from sqlalchemy import (
    Interval,
    case,
    delete,
    func,
    insert,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authentication import LoginAccount
from extractflowia.security.authorization import Principal, PrincipalKind
from extractflowia.security.passwords import PasswordHash
from extractflowia.security.secrets import SecretValue

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import login_accounts, login_attempts, security_audit_events, sessions
from .security import security_audit_insert


@dataclass(frozen=True, slots=True)
class LoginAttemptLimits:
    per_account: int
    per_client: int
    window: timedelta

    def __post_init__(self) -> None:
        counts = (self.per_account, self.per_client)
        if any(type(count) is not int or not 1 <= count < 2**31 for count in counts):
            raise ValueError(
                "Login attempt limits must be positive PostgreSQL integers"
            )
        if self.window <= timedelta(0):
            raise ValueError("Login attempt window must be positive")


class PostgreSQLLoginStore:
    """Keep account hashes and per-identifier budgets in PostgreSQL."""

    def __init__(
        self,
        bind: AsyncEngine | AsyncConnection,
        limits: LoginAttemptLimits,
        counter_key: SecretValue,
    ) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("The login store requires PostgreSQL")
        if len(counter_key.reveal()) != 32:
            raise ValueError("Login attempt counters require a shared 32-byte HMAC key")
        self._limits = limits
        self._counter_key = counter_key
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls,
        bind: AsyncEngine | AsyncConnection,
        limits: LoginAttemptLimits,
        counter_key: SecretValue,
        *,
        schema: str,
        revision: str,
    ) -> "PostgreSQLLoginStore":
        """Verify the PostgreSQL workload before exposing the store."""
        store = cls(bind, limits, counter_key)
        requirement = PostgreSQLReadinessRequirement(
            schema,
            revision,
            (
                RequiredTableAccess(
                    login_accounts.name,
                    frozenset(
                        {
                            TablePrivilege.SELECT,
                            TablePrivilege.INSERT,
                            TablePrivilege.UPDATE,
                        }
                    ),
                ),
                RequiredTableAccess(
                    login_attempts.name,
                    frozenset(
                        {
                            TablePrivilege.SELECT,
                            TablePrivilege.INSERT,
                            TablePrivilege.UPDATE,
                            TablePrivilege.DELETE,
                        }
                    ),
                ),
                RequiredTableAccess(
                    sessions.name,
                    frozenset({TablePrivilege.SELECT, TablePrivilege.UPDATE}),
                ),
                RequiredTableAccess(
                    security_audit_events.name, frozenset({TablePrivilege.INSERT})
                ),
            ),
        )
        await check_postgresql_bind_readiness(bind, requirement)
        return store

    async def create(self, account: LoginAccount) -> None:
        async with self._transaction() as database:
            await database.execute(
                insert(login_accounts).values(
                    principal_id=account.principal.id,
                    login_name=account.login_name,
                    password_hash=account.password_hash.encoded,
                    active=account.active,
                )
            )

    async def find(self, login_name: str) -> LoginAccount | None:
        async with self._transaction() as database:
            result = await database.execute(
                select(login_accounts).where(login_accounts.c.login_name == login_name)
            )
            row = result.mappings().one_or_none()
            if row is None:
                return None
            return LoginAccount(
                row["login_name"],
                Principal(row["principal_id"], PrincipalKind.USER),
                PasswordHash(row["password_hash"]),
                row["active"],
            )

    async def take_attempt(self, login_name: str, client_id: str) -> bool:
        client_key = self._digest(b"client", client_id)
        account_key = self._digest(b"account", login_name)
        async with self._transaction() as database:
            # Always acquire the client first. An account denial still consumes its client attempt.
            if not await self._take(database, client_key, self._limits.per_client):
                return False
            return await self._take(database, account_key, self._limits.per_account)

    async def set_active(
        self,
        principal_id: UUID,
        active: bool,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        """Apply an authorized status change, session revocation and audit in one transaction."""
        if type(active) is not bool:
            raise ValueError("Account status must be a boolean")
        async with self._transaction() as database:
            changed = await database.scalar(
                update(login_accounts)
                .where(
                    login_accounts.c.principal_id == principal_id,
                    login_accounts.c.active.is_distinct_from(active),
                )
                .values(active=active)
                .returning(login_accounts.c.principal_id)
            )
            if changed is None:
                return False
            if not active:
                await database.execute(
                    update(sessions)
                    .where(
                        sessions.c.principal_id == principal_id,
                        sessions.c.revoked_at.is_(None),
                    )
                    .values(
                        revoked_at=func.greatest(
                            func.statement_timestamp(), sessions.c.issued_at
                        )
                    )
                )
            action = (
                SecurityAction.ENABLE_ACCOUNT
                if active
                else SecurityAction.DISABLE_ACCOUNT
            )
            await database.execute(
                security_audit_insert(
                    SecurityAuditEvent(
                        uuid4(),
                        datetime.now(UTC),
                        action,
                        AuditOutcome.APPROVED,
                        correlation_id,
                        actor,
                        principal_id,
                    )
                )
            )
            return True

    async def purge_expired_attempts(self, *, batch_size: int) -> int:
        """Delete a bounded batch of expired counters without waiting for active updates."""
        if type(batch_size) is not int or not 1 <= batch_size <= 10_000:
            raise ValueError("Counter cleanup batch size must be between 1 and 10000")
        now = func.statement_timestamp()
        candidates = (
            select(login_attempts.c.key_digest)
            .where(login_attempts.c.expires_at <= now)
            .order_by(login_attempts.c.expires_at, login_attempts.c.key_digest)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        async with self._transaction() as database:
            result = await database.execute(
                delete(login_attempts)
                .where(
                    login_attempts.c.key_digest.in_(candidates),
                    login_attempts.c.expires_at <= now,
                )
                .returning(login_attempts.c.key_digest)
            )
            return len(result.scalars().all())

    async def _take(self, database: AsyncSession, key: bytes, limit: int) -> bool:
        now = func.statement_timestamp()
        expired = login_attempts.c.expires_at <= now
        statement = postgres_insert(login_attempts).values(
            key_digest=key,
            attempt_count=1,
            expires_at=now + literal(self._limits.window, type_=Interval()),
        )
        query = statement.on_conflict_do_update(
            index_elements=[login_attempts.c.key_digest],
            set_={
                "attempt_count": case(
                    (expired, 1), else_=login_attempts.c.attempt_count + 1
                ),
                "expires_at": case(
                    (expired, statement.excluded.expires_at),
                    else_=login_attempts.c.expires_at,
                ),
            },
            where=or_(expired, login_attempts.c.attempt_count < limit),
        ).returning(login_attempts.c.key_digest)
        result = await database.execute(query)
        return result.scalar_one_or_none() is not None

    def _digest(self, scope: bytes, value: str) -> bytes:
        message = scope + b"\0" + value.encode("utf-8")
        return digest(self._counter_key.reveal(), message, "sha256")

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncSession]:
        error: Exception
        try:
            async with self._sessions.begin() as database:
                yield database
        except IntegrityError:
            error = PersistenceConstraintViolation("PostgreSQL rejected a login record")
        except SQLAlchemyError:
            error = PersistenceUnavailable(
                "PostgreSQL login operation could not complete"
            )
        else:
            return
        raise error from None
