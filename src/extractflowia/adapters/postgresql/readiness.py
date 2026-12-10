"""Verify the schema and privileges required by a PostgreSQL workload."""

from dataclasses import dataclass
from enum import StrEnum
from time import monotonic

from sqlalchemy import Column, MetaData, Table, Text, select, text
from sqlalchemy.engine import ScalarResult
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from sqlalchemy.pool import QueuePool

from extractflowia.adapters.postgresql.connection import (
    PostgreSQLHealth,
    UnsupportedPostgreSQLVersion,
    _read_health,
)
from extractflowia.ports.observability import StorageHealthStatus as StorageHealthStatus
from extractflowia.ports.observability import StorageProbeObserver
from extractflowia.ports.persistence import (
    PersistenceUnavailable,
    StorageCapability,
    UnsupportedStorageCapabilities,
    require_storage_capabilities,
)

POSTGRESQL_CAPABILITIES = frozenset(
    {
        StorageCapability.TRANSACTIONS,
        StorageCapability.ATOMIC_UPDATES,
        StorageCapability.UNIQUE_CONSTRAINTS,
        StorageCapability.CONCURRENT_ACCESS,
        StorageCapability.CONDITIONAL_WRITES,
        StorageCapability.ASYNCHRONOUS_ACCESS,
        StorageCapability.SCHEMA_MIGRATION,
    }
)


class TablePrivilege(StrEnum):
    SELECT = "SELECT"
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"


@dataclass(frozen=True, slots=True)
class RequiredTableAccess:
    table: str
    privileges: frozenset[TablePrivilege]

    def __post_init__(self) -> None:
        if not self.privileges or any(
            not isinstance(privilege, TablePrivilege) for privilege in self.privileges
        ):
            raise ValueError("Specify the PostgreSQL table privileges to verify")


@dataclass(frozen=True, slots=True)
class PostgreSQLReadinessRequirement:
    schema: str
    revision: str
    tables: tuple[RequiredTableAccess, ...]
    capabilities: frozenset[StorageCapability] = frozenset()


class ReadinessIssue(StrEnum):
    SCHEMA_MISMATCH = "schema_mismatch"
    READ_ONLY = "read_only"
    REVISION_MISMATCH = "revision_mismatch"
    SERVER_VERSION_MISMATCH = "server_version_mismatch"
    TABLE_UNAVAILABLE = "table_unavailable"
    PRIVILEGE_MISSING = "privilege_missing"
    POOL_TIMEOUT = "pool_timeout"
    CHECK_FAILED = "check_failed"


class PostgreSQLNotReady(PersistenceUnavailable):
    def __init__(self, issue: ReadinessIssue) -> None:
        self.issue = issue
        super().__init__(f"PostgreSQL readiness failed ({issue.value})")


@dataclass(frozen=True, slots=True)
class PostgreSQLStorageDiagnostic:
    status: StorageHealthStatus
    probe_seconds: float
    checked_out_connections: int | None
    issue: ReadinessIssue | None = None
    missing_capabilities: frozenset[StorageCapability] = frozenset()
    attempts: int = 1


async def diagnose_postgresql_storage(
    bind: AsyncEngine | AsyncConnection,
    requirement: PostgreSQLReadinessRequirement,
    *,
    retry_pool_timeout: bool = False,
    observer: StorageProbeObserver | None = None,
) -> PostgreSQLStorageDiagnostic:
    """Report readiness, optionally retrying one timed-out pool checkout."""
    pool = bind.pool if isinstance(bind, AsyncEngine) else bind.engine.pool
    checked_out = pool.checkedout() if isinstance(pool, QueuePool) else None
    started = monotonic()
    max_attempts = 2 if retry_pool_timeout and isinstance(bind, AsyncEngine) else 1
    for attempt in range(1, max_attempts + 1):
        status = StorageHealthStatus.READY
        issue = None
        missing = frozenset[StorageCapability]()
        try:
            await check_postgresql_bind_readiness(bind, requirement)
        except PostgreSQLNotReady as error:
            issue = error.issue
            if issue is ReadinessIssue.POOL_TIMEOUT and attempt < max_attempts:
                continue
            status = (
                StorageHealthStatus.UNAVAILABLE
                if issue in {ReadinessIssue.POOL_TIMEOUT, ReadinessIssue.CHECK_FAILED}
                else StorageHealthStatus.DEGRADED
            )
        except UnsupportedStorageCapabilities as error:
            status = StorageHealthStatus.DEGRADED
            missing = error.missing
        except PersistenceUnavailable:
            status = StorageHealthStatus.UNAVAILABLE
            issue = ReadinessIssue.CHECK_FAILED
        elapsed = monotonic() - started
        if observer is not None:
            try:
                observer.record_storage_probe(status, elapsed, checked_out)
            except Exception:
                # Optional metrics cannot change storage availability.
                pass
        return PostgreSQLStorageDiagnostic(
            status, elapsed, checked_out, issue, missing, attempt
        )
    raise AssertionError("A storage diagnostic requires at least one attempt")


_TABLE_ACCESS = text("""
    SELECT pg_catalog.has_table_privilege(relation.oid, :privilege)
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname = :schema AND relation.relname = :table
      AND relation.relkind IN ('r', 'p')
""")


async def check_postgresql_bind_readiness(
    bind: AsyncEngine | AsyncConnection, requirement: PostgreSQLReadinessRequirement
) -> None:
    """Check a caller-owned connection or borrow one from the engine."""
    try:
        if isinstance(bind, AsyncEngine):
            async with bind.connect() as connection:
                await require_postgresql_readiness(connection, requirement)
        else:
            await require_postgresql_readiness(bind, requirement)
    except UnsupportedPostgreSQLVersion:
        raise PostgreSQLNotReady(ReadinessIssue.SERVER_VERSION_MISMATCH) from None
    except PoolTimeout:
        raise PostgreSQLNotReady(ReadinessIssue.POOL_TIMEOUT) from None
    except SQLAlchemyError:
        # Pool and driver errors can contain connection details.
        raise PostgreSQLNotReady(ReadinessIssue.CHECK_FAILED) from None


async def require_postgresql_readiness(
    connection: AsyncConnection, requirement: PostgreSQLReadinessRequirement
) -> PostgreSQLHealth:
    """Check readiness on the connection and transaction the caller provides."""
    if connection.dialect.name != "postgresql":
        raise ValueError("This readiness check requires PostgreSQL")
    require_storage_capabilities(POSTGRESQL_CAPABILITIES, requirement.capabilities)

    try:
        health = await _read_health(connection)
        if health.schema != requirement.schema:
            raise PostgreSQLNotReady(ReadinessIssue.SCHEMA_MISMATCH)
        if health.read_only and any(
            access.privileges - {TablePrivilege.SELECT} for access in requirement.tables
        ):
            raise PostgreSQLNotReady(ReadinessIssue.READ_ONLY)

        await _require_table_privilege(
            connection, requirement.schema, "alembic_version", TablePrivilege.SELECT
        )
        version = Table(
            "alembic_version",
            MetaData(),
            Column("version_num", Text),
            schema=requirement.schema,
        )
        revisions: ScalarResult[str] = await connection.scalars(
            select(version.c.version_num).limit(2)
        )
        if revisions.all() != [requirement.revision]:
            raise PostgreSQLNotReady(ReadinessIssue.REVISION_MISMATCH)

        for access in requirement.tables:
            for privilege in sorted(access.privileges):
                await _require_table_privilege(
                    connection, requirement.schema, access.table, privilege
                )
        return health
    except PostgreSQLNotReady:
        raise
    except Exception:
        # Driver errors can contain connection details.
        pass
    raise PostgreSQLNotReady(ReadinessIssue.CHECK_FAILED)


async def _require_table_privilege(
    connection: AsyncConnection, schema: str, table: str, privilege: TablePrivilege
) -> None:
    allowed = await connection.scalar(
        _TABLE_ACCESS, {"schema": schema, "table": table, "privilege": privilege.value}
    )
    if allowed is None:
        raise PostgreSQLNotReady(ReadinessIssue.TABLE_UNAVAILABLE)
    if not allowed:
        raise PostgreSQLNotReady(ReadinessIssue.PRIVILEGE_MISSING)
