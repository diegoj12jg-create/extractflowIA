import asyncio
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from extractflowia.adapters.http_retrieval import (
    HttpxRetrievalTransport,
    SystemAddressResolver,
)
from extractflowia.security.egress import Address, HttpOrigin, OutboundPolicy
from extractflowia.security.retrieval import (
    ApprovedDestination,
    AuthorizedRetriever,
    RetrievalError,
    RetrievalLimits,
)

HOSTNAME = "fixture.invalid"
LOOPBACK = ip_address("127.0.0.1")


class LoopbackResolver:
    def __init__(self) -> None:
        self.calls: list[HttpOrigin] = []

    async def resolve(self, origin: HttpOrigin) -> tuple[Address, ...]:
        self.calls.append(origin)
        return (LOOPBACK,)


def _tls_contexts(tmp_path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    key = ec.generate_private_key(ec.SECP256R1())
    identity = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTNAME)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(identity)
        .issuer_name(identity)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(HOSTNAME)]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_path = tmp_path / "fixture.crt"
    cert_path.write_bytes(cert_pem)
    key_path = tmp_path / "fixture.key"
    key_path.touch(mode=0o600)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_path, key_path)
    client = ssl.create_default_context(cadata=cert_pem.decode("ascii"))
    return server, client


@asynccontextmanager
async def _serve(
    context: ssl.SSLContext, response: bytes
) -> AsyncIterator[tuple[int, list[bytes]]]:
    requests: list[bytes] = []

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            requests.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        server = await asyncio.start_server(handle, str(LOOPBACK), 0, ssl=context)
    except PermissionError:
        pytest.skip("The sandbox does not allow a loopback test listener")
    try:
        assert server.sockets
        yield server.sockets[0].getsockname()[1], requests
    finally:
        server.close()
        await server.wait_closed()


def _retriever(
    host: str, port: int, client: ssl.SSLContext
) -> tuple[HttpOrigin, AuthorizedRetriever, LoopbackResolver]:
    origin = HttpOrigin("https", host, port)
    policy = OutboundPolicy(frozenset(), {origin: (ip_network("127.0.0.1/32"),)})
    resolver = LoopbackResolver()
    return (
        origin,
        AuthorizedRetriever(policy, resolver, HttpxRetrievalTransport(client)),
        resolver,
    )


def test_httpx_pins_loopback_and_verifies_the_original_tls_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server, client = _tls_contexts(tmp_path)
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid:9")

    async def scenario() -> None:
        async with _serve(
            server, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata"
        ) as (port, requests):
            origin, retriever, resolver = _retriever(HOSTNAME, port, client)
            result = await retriever.get(
                f"https://{HOSTNAME}:{port}/source%2Fpart",
                RetrievalLimits(4, 3, 0),
                trusted_origin=origin,
            )
            assert result.body == b"data"
            assert resolver.calls == [origin]
            assert len(requests) == 1
            assert b"GET /source%2Fpart HTTP/1.1" in requests[0]
            assert f"host: {HOSTNAME}:{port}".encode() in requests[0].lower()
            assert b"accept-encoding: identity" in requests[0].lower()

    asyncio.run(scenario())


def test_tls_rejects_a_certificate_for_another_hostname(tmp_path: Path) -> None:
    server, client = _tls_contexts(tmp_path)

    async def scenario() -> None:
        async with _serve(server, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") as (
            port,
            requests,
        ):
            host = "wrong.invalid"
            origin, retriever, _ = _retriever(host, port, client)
            with pytest.raises(RetrievalError, match="External retrieval failed"):
                await retriever.get(
                    f"https://{host}:{port}/",
                    RetrievalLimits(8, 3, 0),
                    trusted_origin=origin,
                )
            assert requests == []

    asyncio.run(scenario())


def test_transport_rejects_disabled_hostname_verification_before_connecting() -> None:
    context = ssl.create_default_context()
    context.check_hostname = False
    origin = HttpOrigin.from_url(f"https://{HOSTNAME}:8443")
    destination = ApprovedDestination(f"https://{HOSTNAME}:8443", origin, (LOOPBACK,))

    async def scenario() -> None:
        with pytest.raises(ValueError, match="certificate and hostname"):
            async with HttpxRetrievalTransport(context).open_get(destination):
                pytest.fail(
                    "A connection was opened with hostname verification disabled"
                )

    asyncio.run(scenario())


def test_system_resolver_returns_ip_literals_without_dns() -> None:
    origin = HttpOrigin.from_url("https://192.0.2.1")
    assert asyncio.run(SystemAddressResolver().resolve(origin)) == (
        ip_address("192.0.2.1"),
    )
