"""Serialize and replay compiled schemas using their trusted SHA-256 identifiers."""

from decimal import Decimal, InvalidOperation
from hashlib import sha256
from io import BytesIO
from uuid import UUID

from extractflowia.application.extraction_selection import SelectedVariable
from extractflowia.application.schema_compiler import (
    UnifiedSchema,
    canonical_schema_bytes,
)
from extractflowia.domain.plugins import PluginReference
from extractflowia.security.config_input import ConfigInput
from extractflowia.security.json_input import InvalidJsonInput, read_json_object

from .variable_definition_input import decode_variable_definition

_MAX_BYTES = 4 * 1024 * 1024


class InvalidSchemaSnapshot(ValueError):
    """The snapshot fails its integrity or version checks."""


def export_schema_snapshot(schema: UnifiedSchema) -> bytes:
    payload = canonical_schema_bytes(
        schema.version, schema.framework_version, schema.plugins, schema.variables
    )
    _verify(payload, schema.integrity_id)
    return payload


def replay_schema_snapshot(
    payload: bytes, *, expected_integrity_id: str
) -> UnifiedSchema:
    """Restore the exact compiled contract without resolving current plugin files."""
    _verify(payload, expected_integrity_id)
    try:
        document = read_json_object(
            BytesIO(payload), max_bytes=_MAX_BYTES, max_depth=12
        )
        version = document["schema_version"]
        if type(version) is not int or version != 1:
            raise InvalidSchemaSnapshot("Unsupported schema snapshot version")
        framework_version = _text(document["framework_version"])
        plugins = tuple(_plugin(value) for value in _items(document["plugins"]))
        variables = tuple(_variable(value) for value in _items(document["variables"]))
        if (
            canonical_schema_bytes(version, framework_version, plugins, variables)
            != payload
        ):
            raise ValueError("Noncanonical snapshot")
    except InvalidSchemaSnapshot:
        raise
    except (InvalidJsonInput, InvalidOperation, KeyError, TypeError, ValueError):
        raise InvalidSchemaSnapshot("Invalid schema snapshot structure") from None

    return UnifiedSchema(
        version, framework_version, plugins, variables, expected_integrity_id
    )


def _verify(payload: bytes, expected: str) -> None:
    if len(payload) > _MAX_BYTES:
        raise InvalidSchemaSnapshot("Schema snapshot exceeds the byte limit")
    if sha256(payload).hexdigest() != expected:
        raise InvalidSchemaSnapshot("Schema snapshot integrity check failed")


def _plugin(value: ConfigInput) -> PluginReference:
    reference = _object(value)
    return PluginReference(UUID(_text(reference["id"])), _text(reference["version"]))


def _variable(value: ConfigInput) -> SelectedVariable:
    record = _object(value)
    definition = _object(record["definition"]).copy()
    reference = _object(definition.pop("reference"))
    metadata = _object(definition.pop("metadata"))
    definition.update(metadata)
    definition["id"] = reference["variable_id"]
    definition["version"] = reference["version"]
    for field in ("minimum_value", "maximum_value"):
        bound = definition[field]
        if bound is not None:
            definition[field] = Decimal(_text(bound))
    return SelectedVariable(
        decode_variable_definition(definition),
        tuple(_plugin(origin) for origin in _items(record["origins"])),
    )


def _text(value: ConfigInput) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Expected text")
    return value


def _object(value: ConfigInput) -> dict[str, ConfigInput]:
    if not isinstance(value, dict):
        raise ValueError("Expected a mapping")
    return value


def _items(value: ConfigInput) -> list[ConfigInput]:
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    return value
