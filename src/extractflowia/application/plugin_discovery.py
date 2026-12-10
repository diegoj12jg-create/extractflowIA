"""Discover and register declarative plugins through the catalog."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from extractflowia.domain.plugins import PluginManifest, PluginReference
from extractflowia.ports.persistence import PersistenceConstraintViolation
from extractflowia.security.authorization import Principal

from .plugin_catalog import PluginCatalogAdministration


class PluginDiscoveryUnavailable(RuntimeError):
    """Configured locations could not be scanned within the allowed limits."""


class PluginDiscoverySource(Protocol):
    async def scan(self) -> tuple[PluginManifest | None, ...]: ...


class PluginDiscoveryOutcome(StrEnum):
    REGISTERED = "registered"
    EXISTING = "existing"
    INVALID = "invalid"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class PluginDiscoveryResult:
    outcome: PluginDiscoveryOutcome
    reference: PluginReference | None = None


class PluginDiscovery:
    def __init__(
        self, source: PluginDiscoverySource, catalog: PluginCatalogAdministration
    ) -> None:
        self._source = source
        self._catalog = catalog

    async def discover(
        self, actor: Principal, *, correlation_id: UUID
    ) -> tuple[PluginDiscoveryResult, ...]:
        """Register valid files in scan order and report each candidate's outcome."""
        await self._catalog.authorize_registration(actor, correlation_id=correlation_id)
        candidates = await self._source.scan()
        definitions: dict[PluginReference, PluginManifest] = {}
        conflicts: set[PluginReference] = set()
        for manifest in candidates:
            if manifest is not None:
                previous = definitions.setdefault(manifest.reference, manifest)
                if previous != manifest:
                    conflicts.add(manifest.reference)

        results: list[PluginDiscoveryResult] = []
        for manifest in candidates:
            if manifest is None:
                results.append(PluginDiscoveryResult(PluginDiscoveryOutcome.INVALID))
                continue
            if manifest.reference in conflicts:
                outcome = PluginDiscoveryOutcome.CONFLICT
            else:
                try:
                    created = await self._catalog.register(
                        actor, manifest, correlation_id=correlation_id
                    )
                except PersistenceConstraintViolation:
                    outcome = PluginDiscoveryOutcome.CONFLICT
                else:
                    outcome = (
                        PluginDiscoveryOutcome.REGISTERED
                        if created
                        else PluginDiscoveryOutcome.EXISTING
                    )
            results.append(PluginDiscoveryResult(outcome, manifest.reference))
        return tuple(results)
