from dataclasses import replace
from uuid import UUID, uuid4

import pytest

from extractflowia.application.plugin_resolution import (
    PluginResolutionError,
    PluginResolutionIssue,
    resolve_plugins,
)
from extractflowia.domain.identity import VariableDefinitionRef, VariableId
from extractflowia.domain.plugins import PluginCategory, PluginManifest, PluginReference
from extractflowia.domain.values import ValueKind
from extractflowia.domain.variables import VariableDefinition


def _plugin(number: int, *dependencies: PluginReference) -> PluginManifest:
    return PluginManifest(
        PluginReference(UUID(int=number), "v1"),
        "Fixture",
        "Fixture variables",
        PluginCategory.DOMAIN,
        (
            VariableDefinition(
                VariableDefinitionRef(VariableId(uuid4()), "v1"),
                "Fixture",
                "Fixture value",
                ValueKind.STRING,
            ),
        ),
        dependencies=dependencies,
    )


def test_resolves_transitive_and_shared_dependencies_once_in_stable_order() -> None:
    base = _plugin(4)
    left = _plugin(2, base.reference)
    right = _plugin(3, base.reference)
    root = _plugin(1, right.reference, left.reference)
    unrelated = _plugin(5)
    available = (root, left, right, base, unrelated)
    selected = (unrelated.reference, root.reference)
    first = resolve_plugins(selected, available, framework_version="v1")
    second = resolve_plugins(
        reversed(selected), reversed(available), framework_version="v1"
    )
    assert first == second
    assert first.index(base) < first.index(left) < first.index(root)
    assert first.index(base) < first.index(right) < first.index(root)
    assert first.count(base) == 1
    assert resolve_plugins((), available, framework_version="v1") == ()


def test_rejects_missing_versions_cycles_and_incompatible_plugins() -> None:
    one = _plugin(1)
    two = _plugin(2, one.reference)
    cycle = replace(one, dependencies=(two.reference,))
    newer = replace(one, reference=replace(one.reference, version="v2"))
    incompatible = replace(one, compatible_framework_versions=frozenset({"v2"}))
    examples = (
        ((two.reference,), (two,), PluginResolutionIssue.MISSING_PLUGIN),
        ((one.reference,), (one, one), PluginResolutionIssue.DUPLICATE_MANIFEST),
        (
            (one.reference,),
            (incompatible,),
            PluginResolutionIssue.FRAMEWORK_INCOMPATIBLE,
        ),
        ((one.reference,), (cycle, two), PluginResolutionIssue.DEPENDENCY_CYCLE),
        (
            (two.reference, newer.reference),
            (one, two, newer),
            PluginResolutionIssue.VERSION_CONFLICT,
        ),
    )
    for selected, available, issue in examples:
        with pytest.raises(PluginResolutionError) as rejected:
            resolve_plugins(selected, available, framework_version="v1")
        assert rejected.value.issue is issue
