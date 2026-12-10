"""Authorize administration of versioned declarative plugins."""

from dataclasses import replace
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

REVISE_PLUGIN = Permission("plugin", "revise")
DUPLICATE_PLUGIN = Permission("plugin", "duplicate")
REGISTER_PLUGIN = Permission("plugin", "register")
ACTIVATE_PLUGIN = Permission("plugin", "activate")
DEACTIVATE_PLUGIN = Permission("plugin", "deactivate")


class PluginRevisionError(ValueError):
    """The requested change violates the versioning contract."""


class AvailablePluginCatalog(Protocol):
    async def available(self) -> tuple[PluginManifest, ...]: ...


class PluginCatalogStore(Protocol):
    async def get(self, reference: PluginReference) -> PluginManifest | None: ...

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

    async def revise(
        self,
        actor: Principal,
        source: PluginReference,
        revised: PluginManifest,
        *,
        correlation_id: UUID,
    ) -> bool:
        """Register a new version of the same plugin from a known historical version."""
        event = await self._authorize(
            actor,
            revised.reference,
            REVISE_PLUGIN,
            SecurityAction.REVISE_PLUGIN,
            correlation_id,
        )
        if revised.reference.id != source.id or revised.reference == source:
            raise PluginRevisionError(
                "A revision requires a new version of the same plugin"
            )
        original = await self._require_version(source)
        definitions = {item.reference: item for item in original.variables}
        if any(
            item.reference in definitions and item != definitions[item.reference]
            for item in revised.variables
        ):
            raise PluginRevisionError(
                "Changed variable definitions require a new version"
            )
        return await self._store.register(revised, event)

    async def duplicate(
        self,
        actor: Principal,
        source: PluginReference,
        target: PluginReference,
        *,
        name: str,
        correlation_id: UUID,
    ) -> bool:
        """Register a copy as a distinct plugin while preserving variable references."""
        event = await self._authorize(
            actor,
            target,
            DUPLICATE_PLUGIN,
            SecurityAction.DUPLICATE_PLUGIN,
            correlation_id,
        )
        if target.id == source.id:
            raise PluginRevisionError("A duplicate requires a distinct plugin identity")
        original = await self._require_version(source)
        duplicate = replace(original, reference=target, name=name)
        return await self._store.register(duplicate, event)

    async def _require_version(self, reference: PluginReference) -> PluginManifest:
        manifest = await self._store.get(reference)
        if manifest is None:
            raise PluginRevisionError("The source plugin version is not registered")
        return manifest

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
