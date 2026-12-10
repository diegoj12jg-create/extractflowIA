"""Load declarative plugins using bounded JSON and YAML readers."""

from typing import BinaryIO
from uuid import UUID

from extractflowia.domain.plugins import PluginCategory, PluginManifest, PluginReference
from extractflowia.security.config_input import ConfigInput
from extractflowia.security.json_input import InvalidJsonInput, read_json_object
from extractflowia.security.yaml_input import InvalidYamlInput, read_yaml_object

from .variable_definition_input import (
    DefinitionInputFormat,
    decode_variable_definition,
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
