import json
from io import BytesIO

import pytest

from extractflowia.adapters.extraction_profile_document import (
    InvalidExtractionProfile,
    export_extraction_profile,
    read_extraction_profile,
)
from extractflowia.adapters.variable_definition_input import DefinitionInputFormat

PLUGIN = {"id": "41016bfd-e71b-49fb-bf1a-45493f86fa45", "version": "v3"}
PROFILE = {
    "schema_version": 1,
    "id": "da547c90-95b1-4e7c-8095-de820ad067c1",
    "version": "v2",
    "name": "Fixture",
    "description": "Portable fixture",
    "plugins": [PLUGIN],
    "excluded_variables": ["0ac19084-6ff3-42d4-a1c5-af5a0004933e"],
}


def test_profile_yaml_import_round_trips_through_deterministic_json() -> None:
    # JSON document syntax is also supported by the YAML parser.
    profile = read_extraction_profile(
        BytesIO(json.dumps(PROFILE).encode()), input_format=DefinitionInputFormat.YAML
    )
    payload = export_extraction_profile(profile)
    assert json.loads(payload) == PROFILE
    recovered = read_extraction_profile(
        BytesIO(payload), input_format=DefinitionInputFormat.JSON
    )
    assert recovered == profile
    assert export_extraction_profile(recovered) == payload


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema_version": True},
        {"credential": "protected fixture"},
        {"plugins": [PLUGIN, PLUGIN]},
        {"plugins": [{"id": "41016bfd-e71b-49fb-bf1a-45493f86fa45"}]},
        {"description": "x" * (256 * 1024)},
    ],
)
def test_profile_import_rejects_invalid_documents(overrides: dict[str, object]) -> None:
    with pytest.raises(InvalidExtractionProfile) as rejected:
        read_extraction_profile(
            BytesIO(json.dumps(PROFILE | overrides).encode()),
            input_format=DefinitionInputFormat.JSON,
        )
    assert "protected fixture" not in str(rejected.value)
