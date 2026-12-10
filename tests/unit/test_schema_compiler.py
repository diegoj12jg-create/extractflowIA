from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
from uuid import UUID, uuid4

import pytest

from extractflowia.adapters.schema_snapshot import (
    InvalidSchemaSnapshot,
    export_schema_snapshot,
    replay_schema_snapshot,
)
from extractflowia.application.schema_compiler import (
    SchemaCompilationError,
    SchemaCompilationIssue,
    compile_schema,
)
from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfile,
)
from extractflowia.domain.identity import VariableDefinitionRef, VariableId
from extractflowia.domain.plugins import PluginCategory, PluginManifest, PluginReference
from extractflowia.domain.values import ValueKind
from extractflowia.domain.variables import VariableDefinition


def _definition(number: int) -> VariableDefinition:
    return VariableDefinition(
        VariableDefinitionRef(VariableId(UUID(int=number)), "v1"),
        f"Fixture {number}",
        "Fixture measurement",
        ValueKind.DECIMAL,
        display_order=number,
    )


def _plugin(*variables: VariableDefinition) -> PluginManifest:
    return PluginManifest(
        PluginReference(UUID(int=1), "v1"),
        "Fixture",
        "Fixture plugin",
        PluginCategory.DOMAIN,
        variables,
    )


def _profile(plugin: PluginManifest) -> ExtractionProfile:
    return ExtractionProfile(
        uuid4(), "v1", "Fixture", "Fixture profile", frozenset({plugin.reference})
    )


def test_schema_orders_dependencies_and_hashes_semantically_equivalent_definitions() -> (
    None
):
    base = replace(
        _definition(3), minimum_value=Decimal("100.0000000000000000000000000000")
    )
    dependent = replace(
        _definition(1), dependencies=frozenset({base.reference.variable_id})
    )
    other = _definition(2)
    plugin = _plugin(dependent, base, other)
    profile = _profile(plugin)
    original = compile_schema(
        profile, ExecutionSelection(), (plugin,), framework_version="v1"
    )
    reordered = replace(
        plugin,
        variables=(other, dependent, replace(base, minimum_value=Decimal("1e2"))),
    )
    second = compile_schema(
        profile, ExecutionSelection(), (reordered,), framework_version="v1"
    )
    assert second == original
    assert len(original.integrity_id) == 64
    assert [item.definition for item in original.variables] == [other, base, dependent]
    modified = replace(
        plugin,
        variables=(dependent, replace(base, minimum_value=Decimal("101")), other),
    )
    assert (
        compile_schema(
            profile, ExecutionSelection(), (modified,), framework_version="v1"
        ).integrity_id
        != original.integrity_id
    )


def test_schema_blocks_missing_cycle_and_empty_selection_without_adding_variables() -> (
    None
):
    first, second = _definition(1), _definition(2)
    first = replace(first, dependencies=frozenset({second.reference.variable_id}))
    plugin = _plugin(first, second)
    profile = _profile(plugin)
    with pytest.raises(SchemaCompilationError) as missing:
        compile_schema(
            profile,
            ExecutionSelection(
                exclude_variables=frozenset({second.reference.variable_id})
            ),
            (plugin,),
            framework_version="v1",
        )
    assert missing.value.issue is SchemaCompilationIssue.MISSING_DEPENDENCY
    assert missing.value.missing == (second.reference.variable_id,)

    cycle = replace(
        plugin,
        variables=(
            first,
            replace(second, dependencies=frozenset({first.reference.variable_id})),
        ),
    )
    with pytest.raises(SchemaCompilationError) as cyclic:
        compile_schema(profile, ExecutionSelection(), (cycle,), framework_version="v1")
    assert cyclic.value.issue is SchemaCompilationIssue.DEPENDENCY_CYCLE
    with pytest.raises(SchemaCompilationError) as empty:
        compile_schema(
            profile,
            ExecutionSelection(plugins=frozenset()),
            (plugin,),
            framework_version="v1",
        )
    assert empty.value.issue is SchemaCompilationIssue.EMPTY_SELECTION


def test_snapshot_replays_without_plugins_and_rejects_changed_bytes() -> None:
    base = replace(_definition(1), minimum_value=Decimal("0.120000000000000000123"))
    plugin = _plugin(base)
    schema = compile_schema(
        _profile(plugin), ExecutionSelection(), (plugin,), framework_version="v1"
    )
    payload = export_schema_snapshot(schema)
    replayed = replay_schema_snapshot(
        payload, expected_integrity_id=schema.integrity_id
    )
    assert replayed == schema
    tampered = payload.replace(b"Fixture", b"Changed", 1)
    with pytest.raises(InvalidSchemaSnapshot, match="integrity"):
        replay_schema_snapshot(tampered, expected_integrity_id=schema.integrity_id)
    noncanonical = payload + b" "
    with pytest.raises(InvalidSchemaSnapshot, match="structure"):
        replay_schema_snapshot(
            noncanonical, expected_integrity_id=sha256(noncanonical).hexdigest()
        )
