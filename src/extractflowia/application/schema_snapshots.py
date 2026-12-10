"""Authorize access to persistent compiled extraction schemas."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.identity import ProjectId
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

from .schema_compiler import UnifiedSchema

SAVE_SCHEMA_SNAPSHOT = Permission("schema_snapshot", "save")
READ_SCHEMA_SNAPSHOT = Permission("schema_snapshot", "read")


class SchemaSnapshotStore(Protocol):
    async def save(
        self,
        project_id: ProjectId,
        schema: UnifiedSchema,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...

    async def get(
        self, project_id: ProjectId, integrity_id: str
    ) -> UnifiedSchema | None: ...


class SchemaSnapshots:
    def __init__(
        self,
        authorization: AuthorizationService,
        store: SchemaSnapshotStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._store = store
        self._audit = audit

    async def save(
        self,
        actor: Principal,
        project_id: ProjectId,
        schema: UnifiedSchema,
        *,
        correlation_id: UUID,
    ) -> bool:
        await self._require(
            actor,
            project_id,
            SAVE_SCHEMA_SNAPSHOT,
            SecurityAction.SAVE_SCHEMA_SNAPSHOT,
            correlation_id,
        )
        return await self._store.save(
            project_id, schema, actor=actor, correlation_id=correlation_id
        )

    async def get(
        self,
        actor: Principal,
        project_id: ProjectId,
        integrity_id: str,
        *,
        correlation_id: UUID,
    ) -> UnifiedSchema | None:
        await self._require(
            actor,
            project_id,
            READ_SCHEMA_SNAPSHOT,
            SecurityAction.READ_SCHEMA_SNAPSHOT,
            correlation_id,
        )
        return await self._store.get(project_id, integrity_id)

    async def _require(
        self,
        actor: Principal,
        project_id: ProjectId,
        permission: Permission,
        action: SecurityAction,
        correlation_id: UUID,
    ) -> None:
        try:
            await self._authorization.require(
                actor, permission, AccessScope(ScopeKind.PROJECT, project_id)
            )
        except AuthorizationDenied:
            pass
        else:
            return

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    action,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    project_id,
                )
            )
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized") from None
