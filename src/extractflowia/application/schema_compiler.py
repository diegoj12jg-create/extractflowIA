"""Compile a deterministic, versioned extraction schema from resolved knowledge."""

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from decimal import Decimal
from enum import StrEnum
from graphlib import CycleError, TopologicalSorter
from hashlib import sha256
from uuid import UUID

from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfile,
)
from extractflowia.domain.identity import VariableId
from extractflowia.domain.plugins import PluginManifest, PluginReference

from .extraction_selection import SelectedVariable, resolve_extraction_selection

_SCHEMA_VERSION = 1


class SchemaCompilationIssue(StrEnum):
    MISSING_DEPENDENCY = "missing_dependency"
    DEPENDENCY_CYCLE = "dependency_cycle"
    EMPTY_SELECTION = "empty_selection"


class SchemaCompilationError(ValueError):
    def __init__(
        self, issue: SchemaCompilationIssue, missing: tuple[VariableId, ...] = ()
    ) -> None:
        self.issue = issue
        self.missing = missing
        super().__init__(f"Schema compilation failed ({issue.value})")


@dataclass(frozen=True, slots=True)
class UnifiedSchema:
    version: int
    framework_version: str
    plugins: tuple[PluginReference, ...]
    variables: tuple[SelectedVariable, ...]
    integrity_id: str


def compile_schema(
    profile: ExtractionProfile,
    overrides: ExecutionSelection,
    available: Iterable[PluginManifest],
    *,
    framework_version: str,
) -> UnifiedSchema:
    selection = resolve_extraction_selection(
        profile, overrides, available, framework_version=framework_version
    )
    variables = {
        item.definition.reference.variable_id: item for item in selection.variables
    }
    if not variables:
        raise SchemaCompilationError(SchemaCompilationIssue.EMPTY_SELECTION)
    missing = {
        dependency
        for item in variables.values()
        for dependency in item.definition.dependencies
        if dependency not in variables
    }
    if missing:
        raise SchemaCompilationError(
            SchemaCompilationIssue.MISSING_DEPENDENCY, tuple(sorted(missing))
        )

    sorter: TopologicalSorter[VariableId] = TopologicalSorter()
    for identifier, variable in variables.items():
        sorter.add(identifier, *sorted(variable.definition.dependencies))
    try:
        sorter.prepare()
    except CycleError:
        raise SchemaCompilationError(SchemaCompilationIssue.DEPENDENCY_CYCLE) from None

    ordered: list[SelectedVariable] = []
    while sorter.is_active():
        ready = sorter.get_ready()
        ordered.extend(
            sorted((variables[identifier] for identifier in ready), key=_display_order)
        )
        sorter.done(*ready)

    items = tuple(ordered)
    canonical = canonical_schema_bytes(
        _SCHEMA_VERSION, framework_version, selection.resolved_plugins, items
    )
    return UnifiedSchema(
        _SCHEMA_VERSION,
        framework_version,
        selection.resolved_plugins,
        items,
        sha256(canonical).hexdigest(),
    )


def canonical_schema_bytes(
    version: int,
    framework_version: str,
    plugins: tuple[PluginReference, ...],
    variables: tuple[SelectedVariable, ...],
) -> bytes:
    document = {
        "schema_version": version,
        "framework_version": framework_version,
        "plugins": [asdict(reference) for reference in plugins],
        "variables": [asdict(variable) for variable in variables],
    }
    return json.dumps(
        document, default=_canonical_value, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _display_order(variable: SelectedVariable) -> tuple[bool, int, UUID]:
    definition = variable.definition
    order = definition.display_order
    return order is None, order or 0, definition.reference.variable_id


def _canonical_value(value: object) -> str | list[object]:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        if value.is_zero():
            return "0"
        sign, digits, exponent = value.as_tuple()
        if not isinstance(exponent, int):
            raise ValueError("Variable bounds must be finite")
        coefficient = "".join(map(str, digits))
        significant = coefficient.rstrip("0")
        return f"{'-' if sign else ''}{significant}e{exponent + len(coefficient) - len(significant)}"
    if isinstance(value, frozenset):
        return sorted(value, key=str)
    raise TypeError("Unsupported canonical schema value")
