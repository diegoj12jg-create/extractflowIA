"""Load declarative plugins using bounded JSON and YAML readers."""

import json
from decimal import Decimal
from io import BytesIO
from typing import BinaryIO
from uuid import UUID

from extractflowia.domain.plugins import PluginCategory, PluginManifest, PluginReference
from extractflowia.security.config_input import ConfigInput
from extractflowia.security.json_input import InvalidJsonInput, read_json_object
from extractflowia.security.yaml_input import InvalidYamlInput, read_yaml_object

from .variable_definition_input import (
    DefinitionInputFormat,
    decode_variable_definition,
    encode_variable_definition,
)

_REQUIRED = {
    "schema_version",
    "id",
    "version",
    "name",
    "description",
    "category",
    "variables",
}
_OPTIONAL = {
    "author",
    "tags",
    "compatible_framework_versions",
    "dependencies",
    "terminology",
}


class InvalidPluginManifest(ValueError):
    """The input is incompatible with the declarative plugin contract."""


def read_plugin_manifest(
    stream: BinaryIO, *, input_format: DefinitionInputFormat
) -> PluginManifest:
    try:
        if input_format is DefinitionInputFormat.JSON:
            document = read_json_object(stream, max_bytes=1024 * 1024, max_depth=8)
        elif input_format is DefinitionInputFormat.YAML:
            document = read_yaml_object(stream, max_bytes=1024 * 1024, max_depth=8)
        else:
            raise InvalidPluginManifest("Unsupported plugin input format")
    except (InvalidJsonInput, InvalidYamlInput, OSError):
        raise InvalidPluginManifest("Plugin manifest could not be read") from None

    version = document.get("schema_version")
    if (
        not _REQUIRED <= document.keys() <= (_REQUIRED | _OPTIONAL)
        or type(version) is not int
        or version != 1
    ):
        raise InvalidPluginManifest("Invalid plugin schema version or fields")

    try:
        author = document.get("author")
        terminology = document.get("terminology", {})
        if not isinstance(terminology, dict):
            raise ValueError("Expected terminology mapping")
        return PluginManifest(
            PluginReference(UUID(_text(document["id"])), _text(document["version"])),
            _text(document["name"]),
            _text(document["description"]),
            PluginCategory(_text(document["category"])),
            tuple(
                decode_variable_definition(item)
                for item in _items(document["variables"])
            ),
            author=_text(author) if author is not None else None,
            tags=_labels(document.get("tags", [])),
            compatible_framework_versions=_labels(
                document.get("compatible_framework_versions", [])
            ),
            dependencies=tuple(
                _reference(item) for item in _items(document.get("dependencies", []))
            ),
            terminology=tuple(
                sorted(
                    (_text(term), _text(value)) for term, value in terminology.items()
                )
            ),
        )
    except (ValueError, TypeError):
        raise InvalidPluginManifest("Invalid declarative plugin values") from None


def export_plugin_manifest(manifest: PluginManifest) -> bytes:
    """Export a bounded, reimportable JSON definition with exact numeric bounds."""
    document: dict[str, ConfigInput] = {
        "schema_version": 1,
        "id": str(manifest.reference.id),
        "version": manifest.reference.version,
        "name": manifest.name,
        "description": manifest.description,
        "category": manifest.category.value,
        "variables": [encode_variable_definition(item) for item in manifest.variables],
        "author": manifest.author,
        "tags": [tag for tag in sorted(manifest.tags)],
        "compatible_framework_versions": [
            version for version in sorted(manifest.compatible_framework_versions)
        ],
        "dependencies": [
            {"id": str(reference.id), "version": reference.version}
            for reference in manifest.dependencies
        ],
        "terminology": dict(manifest.terminology),
    }
    try:
        payload = _encode_json(document).encode("utf-8")
    except (TypeError, ValueError):
        raise InvalidPluginManifest("Plugin manifest could not be exported") from None
    read_plugin_manifest(BytesIO(payload), input_format=DefinitionInputFormat.JSON)
    return payload


def _encode_json(value: ConfigInput) -> str:
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Expected a finite JSON number")
        number = str(value)
        return number if "." in number or "E" in number else number + "E0"
    if isinstance(value, list):
        return "[" + ",".join(_encode_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                f"{json.dumps(key)}:{_encode_json(item)}"
                for key, item in sorted(value.items())
            )
            + "}"
        )
    return json.dumps(value, allow_nan=False)


def _text(value: ConfigInput) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("Expected nonempty text")
    return value


def _items(value: ConfigInput) -> list[ConfigInput]:
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    return value


def _labels(value: ConfigInput) -> frozenset[str]:
    items = _items(value)
    labels = frozenset(_text(item) for item in items)
    if len(labels) != len(items):
        raise ValueError("Expected distinct labels")
    return labels


def _reference(value: ConfigInput) -> PluginReference:
    if not isinstance(value, dict) or set(value) != {"id", "version"}:
        raise ValueError("Expected a versioned plugin reference")
    return PluginReference(UUID(_text(value["id"])), _text(value["version"]))
