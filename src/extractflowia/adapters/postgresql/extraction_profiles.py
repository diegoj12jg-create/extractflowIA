"""Persist reusable extraction profiles without replacing historical versions."""

from uuid import UUID

from sqlalchemy import RowMapping, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.extraction_profiles import (
    ExtractionProfile,
    ExtractionProfileReference,
)
from extractflowia.domain.identity import ProjectId, VariableId
from extractflowia.domain.plugins import PluginReference
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import SecurityAuditEvent

from .schema import extraction_profiles, project_profile_defaults, projects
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

    async def get_default(
        self, project_id: ProjectId
    ) -> ExtractionProfileReference | None:
        try:
            async with self._sessions.begin() as session:
                return await _get_default(session, project_id)
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Project profile default could not be read"
            ) from None

    async def set_default(
        self,
        project_id: ProjectId,
        reference: ExtractionProfileReference,
        *,
        expected: ExtractionProfileReference | None,
        event: SecurityAuditEvent,
    ) -> bool:
        columns = project_profile_defaults.c
        try:
            async with self._sessions.begin() as session:
                project = await session.scalar(
                    select(projects.c.id)
                    .where(projects.c.id == project_id)
                    .with_for_update()
                )
                if project is None:
                    raise PersistenceConstraintViolation("The project is unavailable")
                current = await _get_default(session, project_id)
                if current == reference:
                    return False
                if current != expected:
                    raise PersistenceConstraintViolation(
                        "Project profile default changed"
                    )
                values = {
                    "profile_id": reference.id,
                    "profile_version": reference.version,
                }
                if current is None:
                    await session.execute(
                        insert(project_profile_defaults).values(
                            project_id=project_id, **values
                        )
                    )
                else:
                    await session.execute(
                        update(project_profile_defaults)
                        .where(columns.project_id == project_id)
                        .values(**values)
                    )
                await session.execute(security_audit_insert(event))
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Project profile default could not be saved"
            ) from None


async def _get_default(
    session: AsyncSession, project_id: ProjectId
) -> ExtractionProfileReference | None:
    columns = project_profile_defaults.c
    row = (
        await session.execute(
            select(columns.profile_id, columns.profile_version).where(
                columns.project_id == project_id
            )
        )
    ).one_or_none()
    return (
        ExtractionProfileReference(row.profile_id, row.profile_version)
        if row is not None
        else None
    )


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
