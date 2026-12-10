"""Exchange versioned extraction profiles through the authorized profile service."""

import json
from io import BytesIO
from typing import BinaryIO
from uuid import UUID

from extractflowia.application.extraction_profiles import ExtractionProfiles
from extractflowia.domain.extraction_profiles import (
    ExtractionProfile,
    ExtractionProfileReference,
)
from extractflowia.domain.identity import VariableId
from extractflowia.domain.plugins import PluginReference
from extractflowia.security.authorization import Principal
from extractflowia.security.config_input import ConfigInput
from extractflowia.security.json_input import InvalidJsonInput, read_json_object
from extractflowia.security.yaml_input import InvalidYamlInput, read_yaml_object

from .variable_definition_input import DefinitionInputFormat

_MAX_BYTES = 256 * 1024
_FIELDS = {
    "schema_version",
    "id",
    "version",
    "name",
    "description",
    "plugins",
    "excluded_variables",
}


class InvalidExtractionProfile(ValueError):
    """The document is incompatible with the portable profile contract."""


def read_extraction_profile(
    stream: BinaryIO, *, input_format: DefinitionInputFormat
) -> ExtractionProfile:
    try:
        if input_format is DefinitionInputFormat.JSON:
            document = read_json_object(stream, max_bytes=_MAX_BYTES, max_depth=4)
        elif input_format is DefinitionInputFormat.YAML:
            document = read_yaml_object(stream, max_bytes=_MAX_BYTES, max_depth=4)
        else:
            raise InvalidExtractionProfile("Unsupported profile input format")
    except (InvalidJsonInput, InvalidYamlInput, OSError):
        raise InvalidExtractionProfile("Extraction profile could not be read") from None

    schema_version = document.get("schema_version")
    if (
        document.keys() != _FIELDS
        or type(schema_version) is not int
        or schema_version != 1
    ):
        raise InvalidExtractionProfile("Invalid profile schema version or fields")
    try:
        plugins = _items(document["plugins"])
        exclusions = _items(document["excluded_variables"])
        references = frozenset(_plugin(item) for item in plugins)
        variables = frozenset(VariableId(UUID(_text(item))) for item in exclusions)
        if len({item.id for item in references}) != len(plugins) or len(
            variables
        ) != len(exclusions):
            raise ValueError("Expected distinct profile selections")
        return ExtractionProfile(
            UUID(_text(document["id"])),
            _text(document["version"]),
            _text(document["name"]),
            _text(document["description"]),
            references,
            variables,
        )
    except (TypeError, ValueError):
        raise InvalidExtractionProfile("Invalid extraction profile values") from None


def export_extraction_profile(profile: ExtractionProfile) -> bytes:
    payload = json.dumps(
        {
            "schema_version": 1,
            "id": str(profile.id),
            "version": profile.version,
            "name": profile.name,
            "description": profile.description,
            "plugins": [
                {"id": str(plugin.id), "version": plugin.version}
                for plugin in sorted(
                    profile.plugins, key=lambda item: (item.id, item.version)
                )
            ],
            "excluded_variables": sorted(
                str(item) for item in profile.excluded_variables
            ),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    read_extraction_profile(BytesIO(payload), input_format=DefinitionInputFormat.JSON)
    return payload


class ExtractionProfileDocuments:
    def __init__(self, profiles: ExtractionProfiles) -> None:
        self._profiles = profiles

    async def import_profile(
        self,
        actor: Principal,
        stream: BinaryIO,
        *,
        input_format: DefinitionInputFormat,
        correlation_id: UUID,
    ) -> bool:
        profile = read_extraction_profile(stream, input_format=input_format)
        return await self._profiles.save(actor, profile, correlation_id=correlation_id)

    async def export_profile(
        self,
        actor: Principal,
        reference: ExtractionProfileReference,
        *,
        correlation_id: UUID,
    ) -> bytes | None:
        profile = await self._profiles.get(
            actor, reference.id, reference.version, correlation_id=correlation_id
        )
        return export_extraction_profile(profile) if profile is not None else None


def _plugin(value: ConfigInput) -> PluginReference:
    if not isinstance(value, dict) or value.keys() != {"id", "version"}:
        raise ValueError("Expected a versioned plugin reference")
    return PluginReference(UUID(_text(value["id"])), _text(value["version"]))


def _items(value: ConfigInput) -> list[ConfigInput]:
    if not isinstance(value, list):
        raise ValueError("Expected a profile selection list")
    return value


def _text(value: ConfigInput) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("Expected nonempty profile text")
    return value
