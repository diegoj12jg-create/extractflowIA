"""Authorize and persist a validated extraction configuration."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfile,
)
from extractflowia.domain.identity import EntityId, ProjectId, SnapshotId
from extractflowia.domain.plugins import PluginManifest
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
    SecurityAuditStore,
)
from extractflowia.security.authorization import (
    AccessScope,
    AuthorizationDenied,
    AuthorizationService,
    Permission,
    Principal,
    ScopeKind,
)

from .configuration_limits import ConfigurationLayer, ExecutionLimits, LimitAuthority
from .execution_preflight import ExecutionPreflight, PreparedExtraction
from .schema_snapshots import SchemaSnapshots

CAPTURE_EXTRACTION_CONFIGURATION = Permission("extraction_configuration", "capture")


class ExecutionConfigurationWriter(Protocol):
    async def capture(
        self,
        snapshot_id: SnapshotId,
        prepared: PreparedExtraction,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...


@dataclass(frozen=True, slots=True)
class PreparationRequest:
    project_id: ProjectId
    entity_ids: frozenset[EntityId]
    profile: ExtractionProfile
    selection: ExecutionSelection
    available: tuple[PluginManifest, ...]
    framework_version: str


class ExecutionPreparation:
    def __init__(
        self,
        authorization: AuthorizationService,
        preflight: ExecutionPreflight,
        schemas: SchemaSnapshots,
        configurations: ExecutionConfigurationWriter,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._preflight = preflight
        self._schemas = schemas
        self._configurations = configurations
        self._audit = audit

    async def capture(
        self,
        actor: Principal,
        snapshot_id: SnapshotId,
        request: PreparationRequest,
        *,
        defaults: Mapping[ConfigurationLayer, ExecutionLimits],
        restrictions: Mapping[LimitAuthority, ExecutionLimits],
        correlation_id: UUID,
    ) -> PreparedExtraction:
        """Persist a locally validated configuration using trusted limit policies."""
        try:
            await self._authorization.require(
                actor,
                CAPTURE_EXTRACTION_CONFIGURATION,
                AccessScope(ScopeKind.PROJECT, request.project_id),
            )
        except AuthorizationDenied:
            try:
                await self._audit.append(
                    SecurityAuditEvent(
                        uuid4(),
                        datetime.now(UTC),
                        SecurityAction.CAPTURE_EXTRACTION_CONFIGURATION,
                        AuditOutcome.DENIED,
                        correlation_id,
                        actor,
                        snapshot_id,
                    )
                )
            except Exception:
                pass
            raise AuthorizationDenied("Operation not authorized") from None

        prepared = await self._preflight.prepare(
            actor,
            request.project_id,
            request.entity_ids,
            request.profile,
            request.selection,
            request.available,
            framework_version=request.framework_version,
            defaults=defaults,
            restrictions=restrictions,
            correlation_id=correlation_id,
        )
        await self._schemas.save(
            actor, request.project_id, prepared.schema, correlation_id=correlation_id
        )
        await self._configurations.capture(
            snapshot_id, prepared, actor=actor, correlation_id=correlation_id
        )
        return prepared
