"""Authorize access to reusable extraction profile versions."""

from dataclasses import replace
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfile,
    ExtractionProfileReference,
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

from .plugin_catalog import AvailablePluginCatalog
from .schema_compiler import UnifiedSchema, compile_schema

REVISE_EXTRACTION_PROFILE = Permission("extraction_profile", "revise")
DUPLICATE_EXTRACTION_PROFILE = Permission("extraction_profile", "duplicate")
SAVE_EXTRACTION_PROFILE = Permission("extraction_profile", "save")
READ_EXTRACTION_PROFILE = Permission("extraction_profile", "read")


class ExtractionProfileChangeError(ValueError):
    """A profile derivation has an invalid source or target."""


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

    async def revise(
        self,
        actor: Principal,
        source: ExtractionProfileReference,
        revised: ExtractionProfile,
        *,
        correlation_id: UUID,
    ) -> bool:
        event = await self._authorize(
            actor,
            revised.id,
            REVISE_EXTRACTION_PROFILE,
            SecurityAction.REVISE_EXTRACTION_PROFILE,
            correlation_id,
        )
        if revised.id != source.id or revised.version == source.version:
            raise ExtractionProfileChangeError(
                "A revision requires a new version of the same profile"
            )
        await self._require_version(actor, source, correlation_id=correlation_id)
        return await self._store.save(revised, event)

    async def duplicate(
        self,
        actor: Principal,
        source: ExtractionProfileReference,
        target: ExtractionProfileReference,
        *,
        name: str,
        correlation_id: UUID,
    ) -> bool:
        event = await self._authorize(
            actor,
            target.id,
            DUPLICATE_EXTRACTION_PROFILE,
            SecurityAction.DUPLICATE_EXTRACTION_PROFILE,
            correlation_id,
        )
        if target.id == source.id:
            raise ExtractionProfileChangeError(
                "A duplicate requires a distinct profile identity"
            )
        original = await self._require_version(
            actor, source, correlation_id=correlation_id
        )
        return await self._store.save(
            replace(original, id=target.id, version=target.version, name=name), event
        )

    async def _require_version(
        self,
        actor: Principal,
        reference: ExtractionProfileReference,
        *,
        correlation_id: UUID,
    ) -> ExtractionProfile:
        profile = await self.get(
            actor, reference.id, reference.version, correlation_id=correlation_id
        )
        if profile is None:
            raise ExtractionProfileChangeError(
                "The source profile version is not registered"
            )
        return profile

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


class ExtractionProfileCompatibility:
    def __init__(
        self,
        profiles: ExtractionProfiles,
        plugins: AvailablePluginCatalog,
        *,
        framework_version: str,
    ) -> None:
        if not framework_version.strip():
            raise ValueError("A framework version is required")
        self._profiles = profiles
        self._plugins = plugins
        self._framework_version = framework_version

    async def validate(
        self,
        actor: Principal,
        reference: ExtractionProfileReference,
        *,
        correlation_id: UUID,
    ) -> UnifiedSchema:
        """Check the saved knowledge selection against currently active definitions."""
        profile = await self._profiles.get(
            actor, reference.id, reference.version, correlation_id=correlation_id
        )
        if profile is None:
            raise ExtractionProfileChangeError("The profile version is not registered")
        return compile_schema(
            profile,
            ExecutionSelection(),
            await self._plugins.available(),
            framework_version=self._framework_version,
        )

    async def save_selection(
        self,
        actor: Principal,
        source: ExtractionProfileReference,
        selection: ExecutionSelection,
        target: ExtractionProfileReference,
        *,
        name: str,
        description: str,
        correlation_id: UUID,
    ) -> bool:
        """Save a validated execution selection as an independent reusable profile."""
        if target.id == source.id:
            raise ExtractionProfileChangeError(
                "A saved selection requires a distinct profile identity"
            )
        original = await self._profiles.get(
            actor, source.id, source.version, correlation_id=correlation_id
        )
        if original is None:
            raise ExtractionProfileChangeError(
                "The source profile version is not registered"
            )
        available = await self._plugins.available()
        schema = compile_schema(
            original, selection, available, framework_version=self._framework_version
        )
        selected_plugins = (
            original.plugins if selection.plugins is None else selection.plugins
        )
        selected_variables = {
            item.definition.reference.variable_id for item in schema.variables
        }
        exclusions = frozenset(
            definition.reference.variable_id
            for manifest in available
            if manifest.reference in selected_plugins
            for definition in manifest.variables
            if definition.reference.variable_id not in selected_variables
        )
        profile = ExtractionProfile(
            target.id, target.version, name, description, selected_plugins, exclusions
        )
        return await self._profiles.save(actor, profile, correlation_id=correlation_id)
