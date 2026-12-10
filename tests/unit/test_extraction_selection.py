from dataclasses import replace
from uuid import UUID, uuid4

import pytest

from extractflowia.application.extraction_selection import (
    InvalidExtractionSelection,
    SelectionIssue,
    resolve_extraction_selection,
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
        "Fixture",
        "Fixture variable",
        ValueKind.STRING,
        required=True,
    )


def test_execution_selection_overrides_defaults_without_selecting_dependency_variables() -> (
    None
):
    excluded, included, transitive = (_definition(number) for number in (1, 2, 3))
    dependency = PluginManifest(
        PluginReference(UUID(int=2), "v1"),
        "Dependency",
        "Fixture dependency",
        PluginCategory.CORE,
        (transitive,),
    )
    root = PluginManifest(
        PluginReference(UUID(int=1), "v1"),
        "Root",
        "Fixture plugin",
        PluginCategory.DOMAIN,
        (included, excluded),
        dependencies=(dependency.reference,),
    )
    profile = ExtractionProfile(
        uuid4(),
        "v1",
        "Fixture",
        "Fixture profile",
        frozenset({root.reference}),
        frozenset({excluded.reference.variable_id}),
    )
    available = (root, dependency)
    defaults = resolve_extraction_selection(
        profile, ExecutionSelection(), available, framework_version="v1"
    )
    assert defaults.resolved_plugins == (dependency.reference, root.reference)
    assert [variable.definition for variable in defaults.variables] == [included]

    overrides = ExecutionSelection(
        include_variables=frozenset({excluded.reference.variable_id}),
        exclude_variables=frozenset({included.reference.variable_id}),
    )
    customized = resolve_extraction_selection(
        profile, overrides, reversed(available), framework_version="v1"
    )
    assert [variable.definition for variable in customized.variables] == [excluded]
    assert profile.excluded_variables == {excluded.reference.variable_id}
    assert (
        resolve_extraction_selection(
            profile,
            ExecutionSelection(plugins=frozenset()),
            available,
            framework_version="v1",
        ).variables
        == ()
    )
    with pytest.raises(InvalidExtractionSelection) as invalid:
        resolve_extraction_selection(
            profile,
            ExecutionSelection(
                include_variables=frozenset({transitive.reference.variable_id})
            ),
            available,
            framework_version="v1",
        )
    assert invalid.value.issue is SelectionIssue.VARIABLE_UNAVAILABLE


def test_equal_definitions_consolidate_but_conflicts_require_resolution() -> None:
    definition = _definition(1)
    first = PluginManifest(
        PluginReference(UUID(int=1), "v1"),
        "First",
        "Fixture plugin",
        PluginCategory.CORE,
        (definition,),
    )
    second = replace(first, reference=PluginReference(UUID(int=2), "v1"))
    profile = ExtractionProfile(
        uuid4(),
        "v1",
        "Fixture",
        "Fixture profile",
        frozenset({first.reference, second.reference}),
    )
    result = resolve_extraction_selection(
        profile, ExecutionSelection(), (second, first), framework_version="v1"
    )
    assert len(result.variables) == 1
    assert result.variables[0].origins == (first.reference, second.reference)
    conflicting = replace(
        second, variables=(replace(definition, name="Another meaning"),)
    )
    with pytest.raises(InvalidExtractionSelection) as invalid:
        resolve_extraction_selection(
            profile, ExecutionSelection(), (first, conflicting), framework_version="v1"
        )
    assert invalid.value.issue is SelectionIssue.VARIABLE_CONFLICT
