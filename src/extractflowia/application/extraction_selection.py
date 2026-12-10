"""Resolve reusable profile selection before compiling an extraction schema."""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfile,
)
from extractflowia.domain.identity import VariableId
from extractflowia.domain.plugins import PluginManifest, PluginReference
from extractflowia.domain.variables import VariableDefinition

from .plugin_resolution import resolve_plugins


class SelectionIssue(StrEnum):
    VARIABLE_CONFLICT = "variable_conflict"
    VARIABLE_UNAVAILABLE = "variable_unavailable"


class InvalidExtractionSelection(ValueError):
    def __init__(self, issue: SelectionIssue) -> None:
        self.issue = issue
        super().__init__(f"Invalid extraction selection ({issue.value})")


@dataclass(frozen=True, slots=True)
class SelectedVariable:
    definition: VariableDefinition
    origins: tuple[PluginReference, ...]


@dataclass(frozen=True, slots=True)
class ResolvedExtractionSelection:
    selected_plugins: frozenset[PluginReference]
    resolved_plugins: tuple[PluginReference, ...]
    variables: tuple[SelectedVariable, ...]


def resolve_extraction_selection(
    profile: ExtractionProfile,
    overrides: ExecutionSelection,
    available: Iterable[PluginManifest],
    *,
    framework_version: str,
) -> ResolvedExtractionSelection:
    selected = profile.plugins if overrides.plugins is None else overrides.plugins
    resolved = resolve_plugins(selected, available, framework_version=framework_version)

    definitions: dict[VariableId, VariableDefinition] = {}
    origins: dict[VariableId, list[PluginReference]] = {}
    for manifest in resolved:
        if manifest.reference not in selected:
            continue
        for definition in manifest.variables:
            identifier = definition.reference.variable_id
            if definitions.setdefault(identifier, definition) != definition:
                raise InvalidExtractionSelection(SelectionIssue.VARIABLE_CONFLICT)
            origins.setdefault(identifier, []).append(manifest.reference)

    requested = overrides.include_variables | overrides.exclude_variables
    if overrides.plugins is None:
        requested |= profile.excluded_variables
    if requested - definitions.keys():
        raise InvalidExtractionSelection(SelectionIssue.VARIABLE_UNAVAILABLE)
    excluded = (
        profile.excluded_variables - overrides.include_variables
    ) | overrides.exclude_variables
    variables = tuple(
        SelectedVariable(definitions[identifier], tuple(origins[identifier]))
        for identifier in sorted(definitions.keys() - excluded)
    )
    return ResolvedExtractionSelection(
        selected, tuple(manifest.reference for manifest in resolved), variables
    )
