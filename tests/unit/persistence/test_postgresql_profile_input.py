import json
from io import BytesIO
from pathlib import Path
from uuid import UUID

import pytest

from extractflowia.adapters.postgresql.connection import PostgreSQLTransport
from extractflowia.adapters.postgresql.profile_input import (
    InvalidPostgreSQLProfile,
    ProfileInputFormat,
    read_postgresql_profile,
)
from extractflowia.security.credentials import (
    ActiveCredentialReference,
    CredentialId,
    CredentialReference,
)

PROFILE_ID = "8d448c29-e58b-4c35-967b-38305f3eb19a"
CREDENTIAL_ID = "ccd3a33a-ed57-4449-a0a9-76bf53648e84"
BASE: dict[str, object] = {
    "version": 1,
    "id": PROFILE_ID,
    "name": "Fixture",
    "host": "database.example",
    "port": 5432,
    "database": "fixture",
    "username": "fixture_reader",
    "credential": {"id": CREDENTIAL_ID, "version": 2},
}


def _json(document: dict[str, object]) -> BytesIO:
    return BytesIO(json.dumps(document).encode())


def test_loads_json_profile_with_secure_defaults_and_pinned_reference() -> None:
    profile = read_postgresql_profile(_json(BASE), input_format=ProfileInputFormat.JSON)
    assert profile.id == UUID(PROFILE_ID)
    assert profile.transport is PostgreSQLTransport.TLS
    assert profile.schema == "public"
    assert profile.credential == CredentialReference(
        CredentialId(UUID(CREDENTIAL_ID)), 2
    )


def test_loads_yaml_profile_without_opening_certificate_path() -> None:
    document = f"""
version: 1
id: {PROFILE_ID}
name: Fixture
host: database.example
port: 5432
database: fixture
username: fixture_reader
schema: research
credential:
  id: {CREDENTIAL_ID}
  version: active
root_certificate: /fixture/ca.pem
max_connections: 2
"""
    profile = read_postgresql_profile(
        BytesIO(document.encode()), input_format=ProfileInputFormat.YAML
    )
    assert profile.credential == ActiveCredentialReference(
        CredentialId(UUID(CREDENTIAL_ID))
    )
    assert profile.root_certificate == Path("/fixture/ca.pem")
    assert profile.schema == "research"
    assert profile.max_connections == 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"password": "fixture-private-value"},
        {
            "credential": {
                "id": CREDENTIAL_ID,
                "version": 2,
                "token": "fixture-private-value",
            }
        },
        {"version": True},
        {"version": 2},
        {"port": "5432"},
        {"port": 70000},
        {"max_connections": False},
        {"credential": {"id": CREDENTIAL_ID, "version": -1}},
        {"credential": {"id": CREDENTIAL_ID, "version": True}},
        {"credential": {"id": CREDENTIAL_ID}},
        {"host": "postgresql://fixture-private-value@database.example/fixture"},
        {"schema": "public,other"},
        {"transport": "local_loopback"},
        {"root_certificate": "relative.pem"},
    ],
)
def test_rejects_unsafe_or_unsupported_profile_values(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(InvalidPostgreSQLProfile) as error:
        read_postgresql_profile(
            _json(BASE | overrides), input_format=ProfileInputFormat.JSON
        )
    assert "fixture-private-value" not in str(error.value)


def test_profile_input_is_bounded_and_rejects_duplicate_properties() -> None:
    for raw in (b" " * (16 * 1024 + 1), b'{"version": 1, "version": 2}'):
        with pytest.raises(InvalidPostgreSQLProfile, match="could not be read"):
            read_postgresql_profile(BytesIO(raw), input_format=ProfileInputFormat.JSON)


def test_only_trusted_caller_can_enable_plain_loopback_profile() -> None:
    document = BASE | {"host": "127.0.0.1", "transport": "local_loopback"}
    with pytest.raises(InvalidPostgreSQLProfile, match="explicit local authorization"):
        read_postgresql_profile(_json(document), input_format=ProfileInputFormat.JSON)
    local = read_postgresql_profile(
        _json(document), input_format=ProfileInputFormat.JSON, allow_local_loopback=True
    )
    assert local.transport is PostgreSQLTransport.LOCAL_LOOPBACK
