"""Persist registered manifests and audit their availability changes."""

from io import BytesIO

from sqlalchemy import ScalarResult, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.adapters.plugin_manifest_input import (
    InvalidPluginManifest,
    export_plugin_manifest,
    read_plugin_manifest,
)
from extractflowia.adapters.variable_definition_input import DefinitionInputFormat
from extractflowia.application.plugin_resolution import resolve_plugins
from extractflowia.domain.plugins import PluginManifest, PluginReference
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import SecurityAuditEvent

from .schema import plugin_versions, variable_definition_claims
from .security import security_audit_insert


class PostgreSQLPluginCatalog:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Plugin catalog storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    async def register(
        self, manifest: PluginManifest, event: SecurityAuditEvent
    ) -> bool:
        payload = export_plugin_manifest(manifest)
        columns = plugin_versions.c
        query = (
            insert(plugin_versions)
            .values(
                plugin_id=manifest.reference.id,
                version=manifest.reference.version,
                payload=payload,
            )
            .on_conflict_do_nothing(index_elements=[columns.plugin_id, columns.version])
            .returning(columns.plugin_id)
        )
        try:
            async with self._sessions.begin() as session:
                if await session.scalar(query) is None:
                    existing = await session.scalar(
                        select(columns.payload).where(
                            columns.plugin_id == manifest.reference.id,
                            columns.version == manifest.reference.version,
                        )
                    )
                    if existing is None or _decode(existing) != _decode(payload):
                        raise PersistenceConstraintViolation(
                            "Plugin version already has a definition"
                        )
                    return False
                await _claim_definitions(session, manifest)
                await session.execute(security_audit_insert(event))
                return True
        except (SQLAlchemyError, InvalidPluginManifest):
            raise PersistenceUnavailable(
                "Plugin version could not be registered"
            ) from None

    async def get(self, reference: PluginReference) -> PluginManifest | None:
        columns = plugin_versions.c
        try:
            async with self._sessions.begin() as session:
                payload = await session.scalar(
                    select(columns.payload).where(
                        columns.plugin_id == reference.id,
                        columns.version == reference.version,
                    )
                )
                return _decode(payload) if payload is not None else None
        except (SQLAlchemyError, InvalidPluginManifest):
            raise PersistenceUnavailable("Plugin version could not be read") from None

    async def available(self) -> tuple[PluginManifest, ...]:
        try:
            async with self._sessions.begin() as session:
                return await self._available(session)
        except (SQLAlchemyError, InvalidPluginManifest):
            raise PersistenceUnavailable(
                "Available plugin versions could not be read"
            ) from None

    async def set_active(
        self,
        reference: PluginReference,
        *,
        active: bool,
        framework_version: str,
        event: SecurityAuditEvent,
    ) -> bool:
        columns = plugin_versions.c
        identity = (
            columns.plugin_id == reference.id,
            columns.version == reference.version,
        )
        try:
            async with self._sessions.begin() as session:
                row = (
                    await session.execute(
                        select(columns.active, columns.payload)
                        .where(*identity)
                        .with_for_update()
                    )
                ).one_or_none()
                if row is None:
                    raise PersistenceConstraintViolation(
                        "Plugin version is not registered"
                    )
                if active:
                    manifests = await self._available(session)
                    if not row.active:
                        manifests += (_decode(row.payload),)
                    resolve_plugins(
                        (reference,), manifests, framework_version=framework_version
                    )
                if row.active == active:
                    return False
                await session.execute(
                    update(plugin_versions).where(*identity).values(active=active)
                )
                await session.execute(security_audit_insert(event))
                return True
        except (SQLAlchemyError, InvalidPluginManifest):
            raise PersistenceUnavailable(
                "Plugin availability could not be updated"
            ) from None

    async def _available(self, session: AsyncSession) -> tuple[PluginManifest, ...]:
        columns = plugin_versions.c
        payloads: ScalarResult[bytes] = await session.scalars(
            select(columns.payload)
            .where(columns.active.is_(True))
            .order_by(columns.plugin_id, columns.version)
        )
        return tuple(_decode(payload) for payload in payloads)


async def _claim_definitions(session: AsyncSession, manifest: PluginManifest) -> None:
    claims = variable_definition_claims.c
    plugins = plugin_versions.c
    ordered = sorted(manifest.variables, key=lambda item: item.reference.variable_id)
    for definition in ordered:
        reference = definition.reference
        inserted = await session.scalar(
            insert(variable_definition_claims)
            .values(
                variable_id=reference.variable_id,
                version=reference.version,
                plugin_id=manifest.reference.id,
                plugin_version=manifest.reference.version,
            )
            .on_conflict_do_nothing(index_elements=[claims.variable_id, claims.version])
            .returning(claims.variable_id)
        )
        if inserted is not None:
            continue
        payload = await session.scalar(
            select(plugins.payload)
            .select_from(variable_definition_claims.join(plugin_versions))
            .where(
                claims.variable_id == reference.variable_id,
                claims.version == reference.version,
            )
        )
        if payload is None or definition not in _decode(payload).variables:
            raise PersistenceConstraintViolation(
                "Variable version already has a definition"
            )


def _decode(payload: bytes) -> PluginManifest:
    return read_plugin_manifest(
        BytesIO(payload), input_format=DefinitionInputFormat.JSON
    )
