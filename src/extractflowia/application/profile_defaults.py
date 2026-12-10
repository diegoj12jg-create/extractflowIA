"""Manage the exact default extraction profile for a project."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.extraction_profiles import ExtractionProfileReference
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

from .extraction_profiles import ExtractionProfileCompatibility

SET_DEFAULT_EXTRACTION_PROFILE = Permission("extraction_profile_default", "set")
READ_DEFAULT_EXTRACTION_PROFILE = Permission("extraction_profile_default", "read")


class ProfileDefaultStore(Protocol):
    async def get_default(
        self, project_id: ProjectId
    ) -> ExtractionProfileReference | None: ...

    async def set_default(
        self,
        project_id: ProjectId,
        reference: ExtractionProfileReference,
        *,
        expected: ExtractionProfileReference | None,
        event: SecurityAuditEvent,
    ) -> bool: ...


class ProjectProfileDefaults:
    def __init__(
        self,
        authorization: AuthorizationService,
        store: ProfileDefaultStore,
        audit: SecurityAuditStore,
        compatibility: ExtractionProfileCompatibility,
    ) -> None:
        self._authorization = authorization
        self._store = store
        self._audit = audit
        self._compatibility = compatibility

    async def get(
        self,
        actor: Principal,
        project_id: ProjectId,
        *,
        correlation_id: UUID,
    ) -> ExtractionProfileReference | None:
        await self._authorize(
            actor,
            project_id,
            READ_DEFAULT_EXTRACTION_PROFILE,
            SecurityAction.READ_DEFAULT_EXTRACTION_PROFILE,
            correlation_id,
        )
        return await self._store.get_default(project_id)

    async def set(
        self,
        actor: Principal,
        project_id: ProjectId,
        reference: ExtractionProfileReference,
        *,
        expected: ExtractionProfileReference | None,
        correlation_id: UUID,
    ) -> bool:
        event = await self._authorize(
            actor,
            project_id,
            SET_DEFAULT_EXTRACTION_PROFILE,
            SecurityAction.SET_DEFAULT_EXTRACTION_PROFILE,
            correlation_id,
        )
        await self._compatibility.validate(
            actor, reference, correlation_id=correlation_id
        )
        return await self._store.set_default(
            project_id, reference, expected=expected, event=event
        )

    async def _authorize(
        self,
        actor: Principal,
        project_id: ProjectId,
        permission: Permission,
        action: SecurityAction,
        correlation_id: UUID,
    ) -> SecurityAuditEvent:
        try:
            await self._authorization.require(
                actor, permission, AccessScope(ScopeKind.PROJECT, project_id)
            )
        except AuthorizationDenied:
            outcome = AuditOutcome.DENIED
        else:
            outcome = AuditOutcome.APPROVED
        event = SecurityAuditEvent(
            uuid4(),
            datetime.now(UTC),
            action,
            outcome,
            correlation_id,
            actor,
            project_id,
        )
        if outcome is AuditOutcome.APPROVED:
            return event
        try:
            await self._audit.append(event)
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized") from None
