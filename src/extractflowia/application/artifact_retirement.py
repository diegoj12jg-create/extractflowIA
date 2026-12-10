"""Protect artifact retirement through an exact project permission."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import ArtifactId, ArtifactRetained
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

RETIRE_ARTIFACT = Permission("artifact", "retire")


class ArtifactRetirementStore(Protocol):
    async def retire(
        self,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        """Check active holds and persist the retirement and audit together."""
        ...


class ArtifactRetirement:
    def __init__(
        self,
        authorization: AuthorizationService,
        storage: ArtifactRetirementStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._storage = storage
        self._audit = audit

    async def retire(
        self,
        actor: Principal,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        *,
        correlation_id: UUID,
    ) -> bool:
        try:
            await self._authorization.require(
                actor, RETIRE_ARTIFACT, AccessScope(ScopeKind.PROJECT, project_id)
            )
        except AuthorizationDenied:
            pass
        else:
            try:
                return await self._storage.retire(
                    project_id, artifact_id, actor=actor, correlation_id=correlation_id
                )
            except ArtifactRetained:
                await self._audit_denial(actor, artifact_id, correlation_id)
                raise

        await self._audit_denial(actor, artifact_id, correlation_id)
        raise AuthorizationDenied("Operation not authorized")

    async def _audit_denial(
        self, actor: Principal, artifact_id: ArtifactId, correlation_id: UUID
    ) -> None:
        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.RETIRE_ARTIFACT,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    artifact_id,
                )
            )
        except Exception:
            # Audit failure cannot turn a denied or retained operation into a mutation.
            pass
