import asyncio
import ssl
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from struct import pack
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from extractflowia.adapters.postgresql.connection import (
    PostgreSQLConnectionProfile,
    PostgreSQLTransport,
    PostgreSQLVersionRange,
    _connection_options,
    create_postgresql_engine,
)
from extractflowia.ports.persistence import PersistenceUnavailable
from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialId,
    CredentialReference,
    SecretAccess,
)
from extractflowia.security.secrets import SecretManager, SecretValue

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


@pytest.mark.parametrize(
    ("certificate_host", "startup_expected"),
    [("127.0.0.1", True), ("127.0.0.2", False)],
)
def test_postgresql_tls_verifies_server_identity_before_protocol_startup(
    tmp_path: Path, certificate_host: str, startup_expected: bool
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    identity = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, certificate_host)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(identity)
        .issuer_name(identity)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address(certificate_host))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "postgresql.crt"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path = tmp_path / "postgresql.key"
    key_path.touch(mode=0o600)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_path, key_path)

    async def scenario() -> None:
        completed = asyncio.Event()
        requests: list[bytes] = []
        startup: list[bytes] = []

        async def accept(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                async with asyncio.timeout(3):
                    requests.append(await reader.readexactly(8))
                    writer.write(b"S")
                    await writer.drain()
                    await writer.start_tls(tls, ssl_handshake_timeout=2)
                    # Read just the startup header, before credentials can be requested.
                    startup.append(await reader.readexactly(8))
            except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                pass
            finally:
                writer.close()
                with suppress(ConnectionError, ssl.SSLError):
                    await writer.wait_closed()
                completed.set()

        try:
            server = await asyncio.start_server(accept, "127.0.0.1", 0)
        except PermissionError:
            pytest.skip("The sandbox does not allow a loopback test listener")
        async with server:
            port = server.sockets[0].getsockname()[1]
            profile = replace(
                PROFILE, host="127.0.0.1", port=port, root_certificate=cert_path
            )
            secrets = Mock(spec=SecretManager)
            secrets.resolve = AsyncMock(return_value=SecretValue(b"fixture-password"))
            access = SecretAccess(
                "fixture", "connect", CredentialCategory.DATABASE, str(profile.id)
            )
            engine = create_postgresql_engine(profile, secrets, access)
            try:
                with pytest.raises(
                    PersistenceUnavailable, match="could not be established"
                ):
                    async with engine.connect():
                        pytest.fail("The TLS fixture must close before authentication")
                await asyncio.wait_for(completed.wait(), timeout=3)
            finally:
                await engine.dispose()
        assert requests == [pack("!II", 8, 80877103)]
        if startup_expected:
            assert len(startup) == 1 and startup[0][4:] == pack("!I", 196608)
        else:
            assert startup == []

    asyncio.run(scenario())


def test_postgresql_version_range_includes_only_configured_versions() -> None:
    versions = PostgreSQLVersionRange(170000, 180000)
    assert versions.allows(170000)
    assert versions.allows(170012)
    assert not versions.allows(169999)
    assert not versions.allows(180000)
    for bounds in ((0, 170000), (180000, 170000), (170000, 170000), (True, 170000)):
        with pytest.raises(ValueError, match="version range"):
            PostgreSQLVersionRange(*bounds)
