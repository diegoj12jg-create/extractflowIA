"""Load bounded declarative variable definitions without execution or external I/O."""

from decimal import Decimal
from enum import StrEnum
from typing import BinaryIO
from uuid import UUID

from extractflowia.domain.identity import VariableDefinitionRef, VariableId
from extractflowia.domain.values import ValueKind, ValueMetadata
from extractflowia.domain.variables import VariableDefinition
from extractflowia.security.config_input import ConfigInput
from extractflowia.security.json_input import InvalidJsonInput, read_json_object
from extractflowia.security.yaml_input import InvalidYamlInput, read_yaml_object

_REQUIRED = {"id", "version", "name", "description", "kind"}
_OPTIONAL = {
    "required",
    "category",
    "display_order",
    "unit",
    "currency",
    "precision",
    "allowed_values",
    "minimum_value",
    "maximum_value",
    "extraction_instructions",
    "explanation_required",
    "dependencies",
}


class DefinitionInputFormat(StrEnum):
    JSON = "json"
    YAML = "yaml"


class InvalidVariableDefinition(ValueError):
    """The document cannot be loaded as a versioned variable definition."""


def read_variable_definition(
    stream: BinaryIO, *, input_format: DefinitionInputFormat
) -> VariableDefinition:
    try:
        if input_format is DefinitionInputFormat.JSON:
            document = read_json_object(stream, max_bytes=64 * 1024, max_depth=5)
        elif input_format is DefinitionInputFormat.YAML:
            document = read_yaml_object(stream, max_bytes=64 * 1024, max_depth=5)
        else:
            raise InvalidVariableDefinition(
                "Unsupported variable definition input format"
            )
    except (InvalidJsonInput, InvalidYamlInput, OSError):
        raise InvalidVariableDefinition(
            "Variable definition input could not be read"
        ) from None
    version = document.get("format_version")
    if (
        set(document) != {"format_version", "definition"}
        or type(version) is not int
        or version != 1
    ):
        raise InvalidVariableDefinition(
            "Invalid variable definition document version or fields"
        )
    return decode_variable_definition(document["definition"])


def decode_variable_definition(document: ConfigInput) -> VariableDefinition:
    """Validate a definition object shared by standalone and plugin documents."""
    if not isinstance(document, dict) or not _REQUIRED <= document.keys() <= (
        _REQUIRED | _OPTIONAL
    ):
        raise InvalidVariableDefinition(
            "Unexpected or missing variable definition fields"
        )
    try:
        return VariableDefinition(
            reference=VariableDefinitionRef(
                VariableId(UUID(_text(document["id"]))), _text(document["version"])
            ),
            name=_text(document["name"]),
            description=_text(document["description"]),
            kind=ValueKind(_text(document["kind"])),
            required=_boolean(document.get("required", False)),
            category=_optional_text(document.get("category")),
            display_order=_integer(document.get("display_order")),
            metadata=ValueMetadata(
                _optional_text(document.get("unit")),
                _optional_text(document.get("currency")),
                _integer(document.get("precision")),
            ),
            allowed_values=frozenset(_strings(document.get("allowed_values", []))),
            minimum_value=_decimal(document.get("minimum_value")),
            maximum_value=_decimal(document.get("maximum_value")),
            extraction_instructions=_optional_text(
                document.get("extraction_instructions")
            ),
            explanation_required=_boolean(document.get("explanation_required", False)),
            dependencies=frozenset(
                VariableId(UUID(item))
                for item in _strings(document.get("dependencies", []))
            ),
        )
    except (ValueError, TypeError):
        raise InvalidVariableDefinition("Invalid variable definition values") from None


def encode_variable_definition(
    definition: VariableDefinition,
) -> dict[str, ConfigInput]:
    """Represent a variable definition in the declarative document format."""
    return {
        "id": str(definition.reference.variable_id),
        "version": definition.reference.version,
        "name": definition.name,
        "description": definition.description,
        "kind": definition.kind.value,
        "required": definition.required,
        "category": definition.category,
        "display_order": definition.display_order,
        "unit": definition.metadata.unit,
        "currency": definition.metadata.currency,
        "precision": definition.metadata.precision,
        "allowed_values": [value for value in sorted(definition.allowed_values)],
        "minimum_value": definition.minimum_value,
        "maximum_value": definition.maximum_value,
        "extraction_instructions": definition.extraction_instructions,
        "explanation_required": definition.explanation_required,
        "dependencies": [
            str(identifier) for identifier in sorted(definition.dependencies)
        ],
    }


def _text(value: ConfigInput) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("Expected text")
    return value


def _optional_text(value: ConfigInput) -> str | None:
    return None if value is None else _text(value)


def _strings(value: ConfigInput) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    items = tuple(_text(item) for item in value)
    if len(set(items)) != len(items):
        raise ValueError("Expected distinct values")
    return items


def _integer(value: ConfigInput) -> int | None:
    if value is None or type(value) is int:
        return value
    raise ValueError("Expected an integer")


def _decimal(value: ConfigInput) -> Decimal | None:
    if value is None or isinstance(value, Decimal):
        return value
    if type(value) is int:
        return Decimal(value)
    raise ValueError("Expected an exact number")


def _boolean(value: ConfigInput) -> bool:
    if type(value) is not bool:
        raise ValueError("Expected a boolean")
    return value
