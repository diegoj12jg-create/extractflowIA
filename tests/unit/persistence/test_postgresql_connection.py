from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

from extractflowia.adapters.postgresql.connection import (
    PostgreSQLConnectionProfile,
    PostgreSQLTransport,
    _connection_options,
)
from extractflowia.security.credentials import CredentialId, CredentialReference

PROFILE = PostgreSQLConnectionProfile(
    uuid4(),
    "Fixture database",
    "database.example",
    5432,
    "fixture",
    "fixture_user",
    CredentialReference(CredentialId(uuid4()), 1),
)


def test_remote_profiles_require_tls_and_disable_ambient_client_certificates() -> None:
    options = _connection_options(PROFILE)
    assert options["sslmode"] == "verify-full"
    assert options["sslrootcert"] == "system"
    assert options["sslcertmode"] == "disable"
    assert "password" not in options
    assert "hostaddr" not in options
    explicit = replace(PROFILE, root_certificate=Path("/fixture/ca.pem"))
    assert _connection_options(explicit)["sslrootcert"] == "/fixture/ca.pem"


@pytest.mark.parametrize(
    "host", ["localhost", "database.example", "192.0.2.1", "127.0.0.2"]
)
def test_plain_postgresql_is_restricted_to_explicit_loopback(host: str) -> None:
    with pytest.raises(ValueError, match="loopback"):
        replace(PROFILE, host=host, transport=PostgreSQLTransport.LOCAL_LOOPBACK)


@pytest.mark.parametrize(
    "host", ["db1,db2", "/tmp/socket", "2001:db8::1%en0", "db ..example"]
)
def test_host_must_be_a_single_dns_name_or_ip(host: str) -> None:
    with pytest.raises(ValueError, match="single host"):
        replace(PROFILE, host=host)


def test_local_profile_pins_loopback_and_bounds_pool_and_sql_waits() -> None:
    local = replace(
        PROFILE, host="127.0.0.1", transport=PostgreSQLTransport.LOCAL_LOOPBACK
    )
    options = _connection_options(local)
    assert options["hostaddr"] == "127.0.0.1"
    assert options["sslmode"] == "disable"
    assert "statement_timeout=15000" in str(options["options"])
    with pytest.raises(ValueError, match="limits"):
        replace(local, max_connections=0)
    with pytest.raises(ValueError, match="schema"):
        replace(local, schema="public,other")
