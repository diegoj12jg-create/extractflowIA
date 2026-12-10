"""Authorize replay of a project's historical extraction configuration."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.identity import ProjectId, SnapshotId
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

from .execution_preflight import PreparedExtraction

READ_EXTRACTION_CONFIGURATION = Permission("extraction_configuration", "read")


class ExecutionConfigurationReader(Protocol):
    async def get(
        self, project_id: ProjectId, snapshot_id: SnapshotId
    ) -> PreparedExtraction | None: ...


class ExecutionConfigurationReview:
    def __init__(
        self,
        authorization: AuthorizationService,
        reader: ExecutionConfigurationReader,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._reader = reader
        self._audit = audit

    async def get(
        self,
        actor: Principal,
        project_id: ProjectId,
        snapshot_id: SnapshotId,
        *,
        correlation_id: UUID,
    ) -> PreparedExtraction | None:
        try:
            await self._authorization.require(
                actor,
                READ_EXTRACTION_CONFIGURATION,
                AccessScope(ScopeKind.PROJECT, project_id),
            )
        except AuthorizationDenied:
            pass
        else:
            return await self._reader.get(project_id, snapshot_id)

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.READ_EXTRACTION_CONFIGURATION,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    snapshot_id,
                )
            )
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized") from None
