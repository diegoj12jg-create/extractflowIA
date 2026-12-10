"""Build a bounded PostgreSQL engine from a non-secret connection profile."""

import re
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address
from pathlib import Path
from typing import NotRequired, TypedDict
from uuid import UUID

import psycopg
from psycopg.rows import TupleRow
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from extractflowia.ports.persistence import PersistenceUnavailable
from extractflowia.security.credentials import (
    ActiveCredentialReference,
    CredentialCategory,
    CredentialReference,
    SecretAccess,
)
from extractflowia.security.secrets import SecretManager

_DNS_LABEL = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE | re.ASCII
)
_SCHEMA_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}", re.ASCII)
_LOOPBACK = frozenset({"127.0.0.1", "::1"})


class PostgreSQLTransport(StrEnum):
    TLS = "tls"
    LOCAL_LOOPBACK = "local_loopback"


@dataclass(frozen=True, slots=True)
class PostgreSQLConnectionProfile:
    id: UUID
    name: str
    host: str
    port: int
    database: str
    username: str
    credential: CredentialReference | ActiveCredentialReference
    schema: str = "public"
    transport: PostgreSQLTransport = PostgreSQLTransport.TLS
    root_certificate: Path | None = None
    connection_timeout_seconds: int = 5
    statement_timeout_ms: int = 15_000
    max_connections: int = 5

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not all(
            value.strip() and "\0" not in value
            for value in (self.name, self.database, self.username)
        ):
            raise ValueError(
                "PostgreSQL profiles require an identity, name, database and username"
            )
        if (
            type(self.port) is not int
            or not 1 <= self.port <= 65535
            or not _valid_host(self.host)
        ):
            raise ValueError("PostgreSQL profiles require a single host and valid port")
        if not _SCHEMA_NAME.fullmatch(self.schema):
            raise ValueError("PostgreSQL profiles require a safe schema identifier")
        if not isinstance(self.transport, PostgreSQLTransport):
            raise ValueError("Invalid PostgreSQL transport policy")
        if self.transport is PostgreSQLTransport.LOCAL_LOOPBACK and (
            self.host not in _LOOPBACK or self.root_certificate is not None
        ):
            raise ValueError(
                "Unencrypted PostgreSQL requires an explicitly configured loopback address"
            )
        if (
            self.root_certificate is not None
            and not self.root_certificate.is_absolute()
        ):
            raise ValueError("A PostgreSQL root certificate path must be absolute")
        bounds = (
            (self.connection_timeout_seconds, 2, 3600),
            (self.statement_timeout_ms, 1, 2**31 - 1),
            (self.max_connections, 1, 1000),
        )
        if any(
            type(value) is not int or not lower <= value <= upper
            for value, lower, upper in bounds
        ):
            raise ValueError("Invalid PostgreSQL connection limits")


@dataclass(frozen=True, slots=True)
class PostgreSQLHealth:
    server_version_num: int
    read_only: bool
    tls_active: bool
    schema: str | None


@dataclass(frozen=True, slots=True)
class PostgreSQLVersionRange:
    """Accept PostgreSQL server_version_num values in a half-open interval."""

    minimum: int
    maximum_exclusive: int

    def __post_init__(self) -> None:
        if (
            type(self.minimum) is not int
            or type(self.maximum_exclusive) is not int
            or not 0 < self.minimum < self.maximum_exclusive
        ):
            raise ValueError("Invalid PostgreSQL server version range")

    def allows(self, server_version: int) -> bool:
        return self.minimum <= server_version < self.maximum_exclusive


class UnsupportedPostgreSQLVersion(PersistenceUnavailable):
    """The server version is outside the configured compatibility range."""


def create_postgresql_engine(
    profile: PostgreSQLConnectionProfile,
    secrets: SecretManager,
    access: SecretAccess,
    *,
    versions: PostgreSQLVersionRange | None = None,
) -> AsyncEngine:
    """Resolve each new connection's credential without embedding it in the engine URL."""
    if access.category is not CredentialCategory.DATABASE or access.service_id != str(
        profile.id
    ):
        raise ValueError(
            "PostgreSQL requires a credential scope for its connection profile"
        )

    async def connect() -> psycopg.AsyncConnection[TupleRow]:
        try:
            if isinstance(profile.credential, ActiveCredentialReference):
                secret = await secrets.resolve_active(profile.credential.id, access)
            else:
                secret = await secrets.resolve(profile.credential, access)
            connection = await psycopg.AsyncConnection.connect(
                password=secret.reveal().decode("utf-8"), **_connection_options(profile)
            )
        except Exception:
            # Driver or secret provider failures can include connection details.
            pass
        else:
            if versions is None or versions.allows(connection.info.server_version):
                return connection
            try:
                await connection.close()
            except Exception:
                pass
            raise UnsupportedPostgreSQLVersion(
                "PostgreSQL server version is outside the configured range"
            ) from None
        raise PersistenceUnavailable("PostgreSQL connection could not be established")

    return create_async_engine(
        "postgresql+psycopg://",
        async_creator=connect,
        pool_size=profile.max_connections,
        max_overflow=0,
        pool_timeout=profile.connection_timeout_seconds,
        pool_pre_ping=True,
        hide_parameters=True,
    )


async def check_postgresql_health(engine: AsyncEngine) -> PostgreSQLHealth:
    if engine.dialect.name != "postgresql":
        raise ValueError("This health check requires PostgreSQL")
    try:
        async with engine.connect() as connection:
            return await _read_health(connection)
    except UnsupportedPostgreSQLVersion:
        raise
    except Exception:
        pass
    raise PersistenceUnavailable("PostgreSQL health could not be established")


async def _read_health(connection: AsyncConnection) -> PostgreSQLHealth:
    result = await connection.execute(
        text(
            """
        SELECT CAST(pg_catalog.current_setting('server_version_num') AS INTEGER) AS server_version,
               pg_catalog.current_setting('transaction_read_only') = 'on' AS read_only,
               pg_catalog.current_schema() AS schema_name,
               COALESCE(
                   (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()), FALSE
               ) AS tls_active
        """
        )
    )
    row = result.one()
    return PostgreSQLHealth(
        row.server_version, row.read_only, row.tls_active, row.schema_name
    )


class _ConnectionOptions(TypedDict):
    host: str
    port: int
    dbname: str
    user: str
    connect_timeout: int
    options: str
    gssencmode: str
    sslcertmode: str
    sslmode: str
    sslrootcert: NotRequired[str]
    hostaddr: NotRequired[str]


def _connection_options(profile: PostgreSQLConnectionProfile) -> _ConnectionOptions:
    options: _ConnectionOptions = {
        "host": profile.host,
        "port": profile.port,
        "dbname": profile.database,
        "user": profile.username,
        "connect_timeout": profile.connection_timeout_seconds,
        "options": f"-c search_path={profile.schema} -c statement_timeout={profile.statement_timeout_ms}",
        "gssencmode": "disable",
        "sslcertmode": "disable",
        "sslmode": "verify-full",
    }
    if profile.transport is PostgreSQLTransport.TLS:
        options["sslrootcert"] = (
            str(profile.root_certificate) if profile.root_certificate else "system"
        )
    else:
        options["sslmode"] = "disable"
        options["hostaddr"] = profile.host
    return options


def _valid_host(host: str) -> bool:
    if "%" in host:
        return False
    try:
        ip_address(host)
    except ValueError:
        return (
            len(host) <= 253
            and all(_DNS_LABEL.fullmatch(part) for part in host.rstrip(".").split("."))
            and not host.endswith("..")
        )
    return True
