"""Resolve a deterministic, dependency-first set of exact plugin versions."""

from collections.abc import Iterable
from enum import StrEnum
from graphlib import CycleError, TopologicalSorter
from uuid import UUID

from extractflowia.domain.plugins import PluginManifest, PluginReference


class PluginResolutionIssue(StrEnum):
    DUPLICATE_MANIFEST = "duplicate_manifest"
    MISSING_PLUGIN = "missing_plugin"
    VERSION_CONFLICT = "version_conflict"
    FRAMEWORK_INCOMPATIBLE = "framework_incompatible"
    DEPENDENCY_CYCLE = "dependency_cycle"


class PluginResolutionError(ValueError):
    def __init__(self, issue: PluginResolutionIssue) -> None:
        self.issue = issue
        super().__init__(f"Plugin resolution failed ({issue.value})")


def resolve_plugins(
    selected: Iterable[PluginReference],
    available: Iterable[PluginManifest],
    *,
    framework_version: str,
) -> tuple[PluginManifest, ...]:
    """Resolve selected manifests and transitive dependencies without implicit upgrades."""
    if not framework_version.strip():
        raise ValueError("A framework version is required")
    catalog: dict[PluginReference, PluginManifest] = {}
    for entry in available:
        if entry.reference in catalog:
            raise PluginResolutionError(PluginResolutionIssue.DUPLICATE_MANIFEST)
        catalog[entry.reference] = entry

    pending = list(sorted(set(selected), key=_reference_order, reverse=True))
    graph: dict[PluginReference, tuple[PluginReference, ...]] = {}
    versions: dict[UUID, PluginReference] = {}
    while pending:
        reference = pending.pop()
        if reference in graph:
            continue
        previous = versions.setdefault(reference.id, reference)
        if previous != reference:
            raise PluginResolutionError(PluginResolutionIssue.VERSION_CONFLICT)
        manifest = catalog.get(reference)
        if manifest is None:
            raise PluginResolutionError(PluginResolutionIssue.MISSING_PLUGIN)
        compatible = manifest.compatible_framework_versions
        if compatible and framework_version not in compatible:
            raise PluginResolutionError(PluginResolutionIssue.FRAMEWORK_INCOMPATIBLE)
        dependencies = tuple(sorted(manifest.dependencies, key=_reference_order))
        graph[reference] = dependencies
        pending.extend(reversed(dependencies))

    sorter: TopologicalSorter[PluginReference] = TopologicalSorter()
    for reference in sorted(graph, key=_reference_order):
        sorter.add(reference)
    for reference, dependencies in graph.items():
        sorter.add(reference, *dependencies)
    try:
        return tuple(catalog[reference] for reference in sorter.static_order())
    except CycleError:
        raise PluginResolutionError(PluginResolutionIssue.DEPENDENCY_CYCLE) from None


def _reference_order(reference: PluginReference) -> tuple[UUID, str]:
    return reference.id, reference.version
