"""Authorize access to reusable extraction profile versions."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.extraction_profiles import ExtractionProfile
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

SAVE_EXTRACTION_PROFILE = Permission("extraction_profile", "save")
READ_EXTRACTION_PROFILE = Permission("extraction_profile", "read")


class ExtractionProfileStore(Protocol):
    async def save(
        self, profile: ExtractionProfile, event: SecurityAuditEvent
    ) -> bool: ...

    async def get(self, profile_id: UUID, version: str) -> ExtractionProfile | None: ...


class ExtractionProfiles:
    def __init__(
        self,
        authorization: AuthorizationService,
        store: ExtractionProfileStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._store = store
        self._audit = audit

    async def save(
        self, actor: Principal, profile: ExtractionProfile, *, correlation_id: UUID
    ) -> bool:
        event = await self._authorize(
            actor,
            profile.id,
            SAVE_EXTRACTION_PROFILE,
            SecurityAction.SAVE_EXTRACTION_PROFILE,
            correlation_id,
        )
        return await self._store.save(profile, event)

    async def get(
        self, actor: Principal, profile_id: UUID, version: str, *, correlation_id: UUID
    ) -> ExtractionProfile | None:
        await self._authorize(
            actor,
            profile_id,
            READ_EXTRACTION_PROFILE,
            SecurityAction.READ_EXTRACTION_PROFILE,
            correlation_id,
        )
        return await self._store.get(profile_id, version)

    async def _authorize(
        self,
        actor: Principal,
        profile_id: UUID,
        permission: Permission,
        action: SecurityAction,
        correlation_id: UUID,
    ) -> SecurityAuditEvent:
        try:
            await self._authorization.require(
                actor, permission, AccessScope(ScopeKind.PLATFORM)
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
            profile_id,
        )
        if outcome is AuditOutcome.APPROVED:
            return event
        try:
            await self._audit.append(event)
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized") from None
