from decimal import Decimal
from io import BytesIO

import pytest

from extractflowia.adapters.variable_definition_input import (
    DefinitionInputFormat,
    InvalidVariableDefinition,
    read_variable_definition,
)
from extractflowia.domain.values import ValueKind

ID = "8d448c29-e58b-4c35-967b-38305f3eb19a"


def test_yaml_and_json_load_equivalent_versioned_variables() -> None:
    json = f"""{{"format_version":1,"definition":{{"id":"{ID}","version":"v1",
    "name":"Amount","description":"Measured amount","kind":"decimal",
    "minimum_value":0.10000000000000000001,"required":true,"precision":20}}}}"""
    yaml = f"""
format_version: 1
definition:
  id: {ID}
  version: v1
  name: Amount
  description: Measured amount
  kind: decimal
  minimum_value: 0.10000000000000000001
  required: true
  precision: 20
"""
    first = read_variable_definition(
        BytesIO(json.encode()), input_format=DefinitionInputFormat.JSON
    )
    second = read_variable_definition(
        BytesIO(yaml.encode()), input_format=DefinitionInputFormat.YAML
    )
    assert first == second
    assert first.kind is ValueKind.DECIMAL
    assert first.minimum_value == Decimal("0.10000000000000000001")
    assert first.required and first.metadata.precision == 20


@pytest.mark.parametrize(
    "extra",
    [
        '"secret":"private-fixture"',
        '"required":1',
        '"minimum_value":"0.1"',
        '"allowed_values":["same","same"]',
        '"dependencies":["8d448c29-e58b-4c35-967b-38305f3eb19a"]',
        '"kind":"private-fixture"',
    ],
)
def test_invalid_definitions_fail_without_echoing_input(extra: str) -> None:
    document = f"""{{"format_version":1,"definition":{{"id":"{ID}","version":"v1",
        "name":"Amount","description":"Measured amount","kind":"decimal",{extra}}}}}"""
    with pytest.raises(InvalidVariableDefinition) as error:
        read_variable_definition(
            BytesIO(document.encode()), input_format=DefinitionInputFormat.JSON
        )
    assert "private-fixture" not in str(error.value)


def test_definition_loader_rejects_unbounded_input_and_nonliteral_yaml() -> None:
    with pytest.raises(InvalidVariableDefinition):
        read_variable_definition(
            BytesIO(b" " * 65537), input_format=DefinitionInputFormat.JSON
        )
    with pytest.raises(InvalidVariableDefinition):
        read_variable_definition(
            BytesIO(b"format_version: 1\ndefinition: &anchor {}\n"),
            input_format=DefinitionInputFormat.YAML,
        )
