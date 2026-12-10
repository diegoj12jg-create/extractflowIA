"""Authorize administration of versioned declarative plugins."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.plugins import PluginManifest, PluginReference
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

REGISTER_PLUGIN = Permission("plugin", "register")
ACTIVATE_PLUGIN = Permission("plugin", "activate")
DEACTIVATE_PLUGIN = Permission("plugin", "deactivate")


class PluginCatalogStore(Protocol):
    async def register(
        self, manifest: PluginManifest, event: SecurityAuditEvent
    ) -> bool: ...

    async def set_active(
        self,
        reference: PluginReference,
        *,
        active: bool,
        framework_version: str,
        event: SecurityAuditEvent,
    ) -> bool: ...


class PluginCatalogAdministration:
    def __init__(
        self,
        authorization: AuthorizationService,
        store: PluginCatalogStore,
        audit: SecurityAuditStore,
        *,
        framework_version: str,
    ) -> None:
        if not framework_version.strip():
            raise ValueError("A framework version is required")
        self._authorization = authorization
        self._store = store
        self._audit = audit
        self._framework_version = framework_version

    async def authorize_registration(
        self, actor: Principal, *, correlation_id: UUID
    ) -> None:
        await self._authorize(
            actor, None, REGISTER_PLUGIN, SecurityAction.REGISTER_PLUGIN, correlation_id
        )

    async def register(
        self, actor: Principal, manifest: PluginManifest, *, correlation_id: UUID
    ) -> bool:
        event = await self._authorize(
            actor,
            manifest.reference,
            REGISTER_PLUGIN,
            SecurityAction.REGISTER_PLUGIN,
            correlation_id,
        )
        return await self._store.register(manifest, event)

    async def set_active(
        self,
        actor: Principal,
        reference: PluginReference,
        *,
        active: bool,
        correlation_id: UUID,
    ) -> bool:
        if type(active) is not bool:
            raise ValueError("Plugin availability must be a boolean")
        permission = ACTIVATE_PLUGIN if active else DEACTIVATE_PLUGIN
        action = (
            SecurityAction.ACTIVATE_PLUGIN
            if active
            else SecurityAction.DEACTIVATE_PLUGIN
        )
        event = await self._authorize(
            actor, reference, permission, action, correlation_id
        )
        return await self._store.set_active(
            reference,
            active=active,
            framework_version=self._framework_version,
            event=event,
        )

    async def _authorize(
        self,
        actor: Principal,
        reference: PluginReference | None,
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
            reference.id if reference is not None else None,
        )
        if outcome is AuditOutcome.APPROVED:
            return event
        try:
            await self._audit.append(event)
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized") from None
