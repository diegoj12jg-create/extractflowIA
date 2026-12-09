"""HTTPX retrieval pinned to an address approved by the outbound policy."""

import asyncio
import socket
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from ipaddress import ip_address

import httpx

from extractflowia.security.egress import Address, DestinationDenied, HttpOrigin
from extractflowia.security.retrieval import (
    ApprovedDestination,
    RetrievalError,
    RetrievalResponse,
)

_CHUNK_SIZE = 16 * 1024


class SystemAddressResolver:
    """Resolve an absolute DNS name before an outbound connection is permitted."""

    async def resolve(self, origin: HttpOrigin) -> tuple[Address, ...]:
        try:
            literal = ip_address(origin.host)
        except ValueError:
            pass
        else:
            return (literal,)

        records = await asyncio.get_running_loop().getaddrinfo(
            f"{origin.host}.",
            origin.port,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
        return tuple(
            dict.fromkeys(
                ip_address(address[0])
                for family, _, _, _, address in records
                if family in (socket.AF_INET, socket.AF_INET6)
            )
        )


class HttpxRetrievalTransport:
    """Open one isolated HTTP hop using an approved IP and the original TLS identity."""

    def __init__(self, tls_context: ssl.SSLContext | None = None) -> None:
        self._tls_context = tls_context

    @asynccontextmanager
    async def open_get(
        self, destination: ApprovedDestination
    ) -> AsyncIterator[RetrievalResponse]:
        origin = destination.origin
        if not destination.addresses or HttpOrigin.from_url(destination.url) != origin:
            raise DestinationDenied("Missing or inconsistent approved destination")
        if self._tls_context is not None and (
            not self._tls_context.check_hostname
            or self._tls_context.verify_mode != ssl.CERT_REQUIRED
        ):
            raise ValueError("TLS certificate and hostname validation are required")

        host = f"[{origin.host}]" if ":" in origin.host else origin.host
        pinned_url = httpx.URL(destination.url).copy_with(
            host=str(destination.addresses[0])
        )
        request = httpx.Request(
            "GET",
            pinned_url,
            headers={"Host": f"{host}:{origin.port}", "Accept-Encoding": "identity"},
            extensions={"sni_hostname": origin.host},
        )
        # A fresh pool prevents reuse of an IP connection with a different TLS hostname.
        # The low-level transport has no redirect handling, cookies or request URL logging.
        async with httpx.AsyncHTTPTransport(
            verify=self._tls_context if self._tls_context is not None else True,
            trust_env=False,
            retries=0,
        ) as transport:
            response = await transport.handle_async_request(request)
            try:
                encodings = response.headers.get_list(
                    "content-encoding", split_commas=True
                )
                if any(
                    encoding.strip().lower() != "identity" for encoding in encodings
                ):
                    raise RetrievalError(
                        "Encoded HTTP response bodies are not supported"
                    )
                locations = response.headers.get_list("location")
                if len(locations) > 1:
                    raise RetrievalError(
                        "External retrieval returned an ambiguous redirect"
                    )
                yield RetrievalResponse(
                    response.status_code,
                    response.aiter_raw(chunk_size=_CHUNK_SIZE),
                    locations[0] if locations else None,
                )
            finally:
                await response.aclose()
