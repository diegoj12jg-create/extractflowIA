"""Parse bounded declarative input into PostgreSQL connection profile metadata."""

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO, TypedDict
from uuid import UUID

from extractflowia.security.config_input import ConfigInput
from extractflowia.security.credentials import (
    ActiveCredentialReference,
    CredentialId,
    CredentialReference,
)
from extractflowia.security.json_input import InvalidJsonInput, read_json_object
from extractflowia.security.yaml_input import InvalidYamlInput, read_yaml_object

from .connection import PostgreSQLConnectionProfile, PostgreSQLTransport

_PROFILE_VERSION = 1
_REQUIRED_KEYS = frozenset(
    {"version", "id", "name", "host", "port", "database", "username", "credential"}
)
_OPTIONAL_KEYS = frozenset(
    {
        "schema",
        "transport",
        "root_certificate",
        "connection_timeout_seconds",
        "statement_timeout_ms",
        "max_connections",
    }
)


class ProfileInputFormat(StrEnum):
    JSON = "json"
    YAML = "yaml"


class InvalidPostgreSQLProfile(ValueError):
    """The input cannot describe a safe PostgreSQL connection profile."""


class _ProfileOptions(TypedDict, total=False):
    schema: str
    transport: PostgreSQLTransport
    root_certificate: Path
    connection_timeout_seconds: int
    statement_timeout_ms: int
    max_connections: int


def read_postgresql_profile(
    stream: BinaryIO,
    *,
    input_format: ProfileInputFormat,
    allow_local_loopback: bool = False,
) -> PostgreSQLConnectionProfile:
    """Read one metadata-only profile without resolving credentials or opening paths."""
    try:
        if input_format is ProfileInputFormat.JSON:
            document = read_json_object(stream, max_bytes=16 * 1024, max_depth=4)
        elif input_format is ProfileInputFormat.YAML:
            document = read_yaml_object(stream, max_bytes=16 * 1024, max_depth=4)
        else:
            raise InvalidPostgreSQLProfile("Unsupported PostgreSQL profile format")
    except (InvalidJsonInput, InvalidYamlInput, OSError):
        raise InvalidPostgreSQLProfile(
            "PostgreSQL profile input could not be read"
        ) from None

    keys = set(document)
    if not _REQUIRED_KEYS <= keys or keys - (_REQUIRED_KEYS | _OPTIONAL_KEYS):
        raise InvalidPostgreSQLProfile(
            "Unexpected or missing PostgreSQL profile fields"
        )
    if _integer(document, "version") != _PROFILE_VERSION:
        raise InvalidPostgreSQLProfile("Unsupported PostgreSQL profile version")
    try:
        profile = PostgreSQLConnectionProfile(
            id=UUID(_string(document, "id")),
            name=_string(document, "name"),
            host=_string(document, "host"),
            port=_integer(document, "port"),
            database=_string(document, "database"),
            username=_string(document, "username"),
            credential=_credential(document["credential"]),
            **_options(document),
        )
    except InvalidPostgreSQLProfile:
        raise
    except ValueError:
        raise InvalidPostgreSQLProfile("Invalid PostgreSQL profile values") from None
    if (
        profile.transport is PostgreSQLTransport.LOCAL_LOOPBACK
        and allow_local_loopback is not True
    ):
        raise InvalidPostgreSQLProfile(
            "Unencrypted loopback profiles require explicit local authorization"
        )
    return profile


def _credential(value: ConfigInput) -> CredentialReference | ActiveCredentialReference:
    if not isinstance(value, dict) or set(value) != {"id", "version"}:
        raise InvalidPostgreSQLProfile("A profile requires a credential ID and version")
    credential_id = CredentialId(UUID(_string(value, "id")))
    if value["version"] == "active":
        return ActiveCredentialReference(credential_id)
    return CredentialReference(credential_id, _integer(value, "version"))


def _options(document: Mapping[str, ConfigInput]) -> _ProfileOptions:
    options: _ProfileOptions = {}
    if "schema" in document:
        options["schema"] = _string(document, "schema")
    if "transport" in document:
        options["transport"] = PostgreSQLTransport(_string(document, "transport"))
    if "root_certificate" in document:
        options["root_certificate"] = Path(_string(document, "root_certificate"))
    if "connection_timeout_seconds" in document:
        options["connection_timeout_seconds"] = _integer(
            document, "connection_timeout_seconds"
        )
    if "statement_timeout_ms" in document:
        options["statement_timeout_ms"] = _integer(document, "statement_timeout_ms")
    if "max_connections" in document:
        options["max_connections"] = _integer(document, "max_connections")
    return options


def _string(document: Mapping[str, ConfigInput], key: str) -> str:
    value = document[key]
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise InvalidPostgreSQLProfile(f"Invalid PostgreSQL profile field {key}")
    return value


def _integer(document: Mapping[str, ConfigInput], key: str) -> int:
    value = document[key]
    if type(value) is not int:
        raise InvalidPostgreSQLProfile(f"Invalid PostgreSQL profile field {key}")
    return value
