import json
from dataclasses import replace
from decimal import Decimal
from io import BytesIO
from uuid import UUID

import pytest

from extractflowia.adapters.plugin_manifest_input import (
    InvalidPluginManifest,
    export_plugin_manifest,
    read_plugin_manifest,
)
from extractflowia.adapters.variable_definition_input import DefinitionInputFormat
from extractflowia.domain.plugins import PluginCategory, PluginManifest, PluginReference
from extractflowia.domain.values import ValueKind, ValueMetadata

PLUGIN_ID = "8d448c29-e58b-4c35-967b-38305f3eb19a"
DEPENDENCY_ID = "b8ee2e92-9f3c-4392-80a3-f7ae687c9ee3"
VARIABLE: dict[str, object] = {
    "id": "ccd3a33a-ed57-4449-a0a9-76bf53648e84",
    "version": "v3",
    "name": "Category",
    "description": "Observed category",
    "kind": "enum",
    "allowed_values": ["north", "south"],
}
MANIFEST: dict[str, object] = {
    "schema_version": 1,
    "id": PLUGIN_ID,
    "version": "v1",
    "name": "Fixture",
    "description": "Fixture definitions",
    "category": "domain",
    "variables": [VARIABLE],
}


def _read(document: dict[str, object]) -> PluginManifest:
    return read_plugin_manifest(
        BytesIO(json.dumps(document).encode()), input_format=DefinitionInputFormat.JSON
    )


def test_manifest_keeps_exact_plugin_and_variable_versions() -> None:
    plugin = _read(
        MANIFEST
        | {
            "dependencies": [{"id": DEPENDENCY_ID, "version": "v2"}],
            "terminology": {"zone": "An observed region"},
        }
    )
    assert plugin.reference == PluginReference(UUID(PLUGIN_ID), "v1")
    assert plugin.category is PluginCategory.DOMAIN
    assert plugin.variables[0].reference.version == "v3"
    assert plugin.dependencies == (PluginReference(UUID(DEPENDENCY_ID), "v2"),)
    assert plugin.terminology == (("zone", "An observed region"),)


@pytest.mark.parametrize(
    "overrides",
    [
        {"script": "protected fixture"},
        {"schema_version": True},
        {"variables": [VARIABLE, VARIABLE | {"version": "v4"}]},
        {"dependencies": [{"id": PLUGIN_ID, "version": "v2"}]},
        {"dependencies": [{"id": DEPENDENCY_ID}]},
    ],
)
def test_manifest_rejects_unsafe_fields_and_conflicting_references(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(InvalidPluginManifest) as rejected:
        _read(MANIFEST | overrides)
    assert "protected fixture" not in str(rejected.value)


def test_manifest_export_reimports_exact_fields_and_numbers() -> None:
    plugin = _read(
        MANIFEST
        | {
            "author": "Fixture author",
            "tags": ["zone", "region"],
            "dependencies": [{"id": DEPENDENCY_ID, "version": "v2"}],
            "compatible_framework_versions": ["v1", "v2"],
            "terminology": {"zone": "An observed region"},
        }
    )
    bound = Decimal("-0.1000000000000000000001")
    variable = replace(
        plugin.variables[0],
        kind=ValueKind.DECIMAL,
        allowed_values=frozenset(),
        minimum_value=bound,
        maximum_value=Decimal("1E+4500"),
        metadata=ValueMetadata(unit="km", precision=25),
        extraction_instructions='Find the "observed" region.',
    )
    plugin = replace(plugin, variables=(variable,))
    payload = export_plugin_manifest(plugin)

    recovered = read_plugin_manifest(
        BytesIO(payload), input_format=DefinitionInputFormat.JSON
    )
    assert recovered == plugin
    assert recovered.variables[0].minimum_value == bound
    assert export_plugin_manifest(recovered) == payload


def test_manifest_export_rejects_a_document_too_large_to_reimport() -> None:
    plugin = replace(_read(MANIFEST), description="x" * (1024 * 1024))
    with pytest.raises(InvalidPluginManifest, match="could not be read"):
        export_plugin_manifest(plugin)
