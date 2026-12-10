"""Authorize, journal and perform recoverable physical artifact cleanup."""

import asyncio
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import (
    ArtifactId,
    ArtifactPurgeStore,
    ArtifactReference,
    ArtifactUnavailable,
)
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

PURGE_ARTIFACT = Permission("artifact", "purge")


class ArtifactPurgeLedger(Protocol):
    async def begin_purge(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        store_name: str,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> ArtifactReference | None: ...

    async def finish_purge(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        store_name: str,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...


class ArtifactPurge:
    def __init__(
        self,
        authorization: AuthorizationService,
        ledger: ArtifactPurgeLedger,
        storage: ArtifactPurgeStore,
        store_name: str,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._ledger = ledger
        self._storage = storage
        self._store_name = store_name
        self._audit = audit
        self._slot = asyncio.Lock()

    async def purge(
        self,
        actor: Principal,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        *,
        correlation_id: UUID,
    ) -> bool:
        await self._require_permission(actor, project_id, artifact_id, correlation_id)
        if self._slot.locked():
            raise ArtifactUnavailable("Artifact cleanup is already in progress")
        await self._slot.acquire()
        try:
            reference = await self._ledger.begin_purge(
                project_id,
                artifact_id,
                self._store_name,
                actor=actor,
                correlation_id=correlation_id,
            )
            if reference is None:
                self._slot.release()
                return False
            removal = asyncio.create_task(
                asyncio.to_thread(self._storage.remove_verified, reference)
            )
        except BaseException:
            self._slot.release()
            raise
        removal.add_done_callback(self._release_slot)
        await asyncio.shield(removal)
        return await self._ledger.finish_purge(
            project_id,
            artifact_id,
            self._store_name,
            actor=actor,
            correlation_id=correlation_id,
        )

    def _release_slot(self, removal: asyncio.Task[bool]) -> None:
        self._slot.release()
        if not removal.cancelled():
            removal.exception()

    async def _require_permission(
        self,
        actor: Principal,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        correlation_id: UUID,
    ) -> None:
        try:
            await self._authorization.require(
                actor, PURGE_ARTIFACT, AccessScope(ScopeKind.PROJECT, project_id)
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
                    SecurityAction.REQUEST_ARTIFACT_PURGE,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    artifact_id,
                )
            )
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized")
