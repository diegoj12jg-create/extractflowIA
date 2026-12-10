"""Persist reusable extraction profiles without replacing historical versions."""

from uuid import UUID

from sqlalchemy import RowMapping, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.extraction_profiles import ExtractionProfile
from extractflowia.domain.identity import VariableId
from extractflowia.domain.plugins import PluginReference
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import SecurityAuditEvent

from .schema import extraction_profiles
from .security import security_audit_insert


class PostgreSQLExtractionProfiles:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Extraction profile storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    async def save(self, profile: ExtractionProfile, event: SecurityAuditEvent) -> bool:
        columns = extraction_profiles.c
        query = (
            insert(extraction_profiles)
            .values(
                id=profile.id,
                version=profile.version,
                name=profile.name,
                description=profile.description,
                plugins=[
                    {"id": str(plugin.id), "version": plugin.version}
                    for plugin in sorted(
                        profile.plugins, key=lambda ref: (ref.id, ref.version)
                    )
                ],
                excluded_variables=sorted(
                    str(identifier) for identifier in profile.excluded_variables
                ),
            )
            .on_conflict_do_nothing(index_elements=[columns.id, columns.version])
            .returning(columns.id)
        )
        try:
            async with self._sessions.begin() as session:
                if await session.scalar(query) is None:
                    stored = await _get(session, profile.id, profile.version)
                    if stored != profile:
                        raise PersistenceConstraintViolation(
                            "Extraction profile version already exists"
                        )
                    return False
                await session.execute(security_audit_insert(event))
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Extraction profile could not be saved"
            ) from None

    async def get(self, profile_id: UUID, version: str) -> ExtractionProfile | None:
        try:
            async with self._sessions.begin() as session:
                return await _get(session, profile_id, version)
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Extraction profile could not be read"
            ) from None


async def _get(
    session: AsyncSession, profile_id: UUID, version: str
) -> ExtractionProfile | None:
    columns = extraction_profiles.c
    result = await session.execute(
        select(extraction_profiles).where(
            columns.id == profile_id, columns.version == version
        )
    )
    row = result.mappings().one_or_none()
    return _decode(row) if row is not None else None


def _decode(row: RowMapping) -> ExtractionProfile:
    try:
        plugins = frozenset(
            PluginReference(UUID(item["id"]), item["version"])
            for item in row["plugins"]
        )
        variables = frozenset(
            VariableId(UUID(item)) for item in row["excluded_variables"]
        )
        if len(plugins) != len(row["plugins"]) or len(variables) != len(
            row["excluded_variables"]
        ):
            raise ValueError("Expected unique profile selections")
        return ExtractionProfile(
            row["id"],
            row["version"],
            row["name"],
            row["description"],
            plugins,
            variables,
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        raise PersistenceUnavailable("Stored extraction profile is invalid") from None
