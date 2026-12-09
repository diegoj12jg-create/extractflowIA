"""Bounded, authorized retrieval without coupling policy to a transport library."""

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from math import isfinite
from typing import Protocol
from urllib.parse import urljoin, urlsplit, urlunsplit

from .egress import Address, DestinationDenied, HttpOrigin, OutboundPolicy

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class RetrievalError(RuntimeError):
    """External retrieval could not safely complete."""


@dataclass(frozen=True, slots=True)
class RetrievalLimits:
    max_bytes: int
    timeout_seconds: float
    max_redirects: int

    def __post_init__(self) -> None:
        if type(self.max_bytes) is not int or self.max_bytes < 1:
            raise ValueError("Retrieval byte limit must be a positive integer")
        if type(self.max_redirects) is not int or self.max_redirects < 0:
            raise ValueError("Retrieval redirect limit must be a non-negative integer")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("Retrieval timeout must be positive and finite")


@dataclass(frozen=True, slots=True)
class ApprovedDestination:
    url: str = field(repr=False)
    origin: HttpOrigin
    addresses: tuple[Address, ...]


@dataclass(frozen=True, slots=True)
class RetrievalResponse:
    status: int
    body: AsyncIterator[bytes] = field(repr=False)
    location: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class RetrievedContent:
    url: str = field(repr=False)
    body: bytes = field(repr=False)


class AddressResolver(Protocol):
    async def resolve(self, origin: HttpOrigin) -> Sequence[Address]: ...


class RetrievalTransport(Protocol):
    def open_get(
        self, destination: ApprovedDestination
    ) -> AbstractAsyncContextManager[RetrievalResponse]:
        """Connect to an approved address without fresh DNS or automatic redirects.

        Authenticate TLS against the original hostname, exclude ambient credentials,
        and bound decoded body chunks before yielding them.
        """
        ...


class AuthorizedRetriever:
    def __init__(
        self,
        policy: OutboundPolicy,
        resolver: AddressResolver,
        transport: RetrievalTransport,
    ) -> None:
        self._policy = policy
        self._resolver = resolver
        self._transport = transport

    async def get(
        self,
        url: str,
        limits: RetrievalLimits,
        *,
        trusted_origin: HttpOrigin | None = None,
    ) -> RetrievedContent:
        try:
            async with asyncio.timeout(limits.timeout_seconds):
                return await self._get(url, limits, trusted_origin)
        except (DestinationDenied, RetrievalError):
            raise
        except TimeoutError:
            message = "External retrieval timed out"
        except Exception:
            # Transport and resolver exceptions can include request or endpoint details.
            message = "External retrieval failed"
        raise RetrievalError(message)

    async def _get(
        self, url: str, limits: RetrievalLimits, trusted_origin: HttpOrigin | None
    ) -> RetrievedContent:
        requested = url
        visited: set[str] = set()
        for followed in range(limits.max_redirects + 1):
            origin = self._policy.authorize_url(
                requested, trusted_origin=trusted_origin
            )
            canonical = _canonical_url(requested, origin)
            if canonical in visited:
                raise RetrievalError("External retrieval redirected in a loop")
            visited.add(canonical)
            addresses = self._policy.authorize_addresses(
                origin,
                await self._resolver.resolve(origin),
                trusted_origin=trusted_origin,
            )
            async with self._transport.open_get(
                ApprovedDestination(canonical, origin, addresses)
            ) as response:
                if response.status in _REDIRECT_STATUSES:
                    if followed >= limits.max_redirects:
                        raise RetrievalError(
                            "External retrieval exceeded its redirect limit"
                        )
                    requested = _redirect_url(canonical, response.location)
                    continue
                if not 200 <= response.status < 300:
                    raise RetrievalError(
                        "External retrieval returned an unsuccessful status"
                    )
                return RetrievedContent(
                    canonical, await _read_body(response.body, limits.max_bytes)
                )
        raise RetrievalError("External retrieval exceeded its redirect limit")


def _canonical_url(url: str, origin: HttpOrigin) -> str:
    parsed = urlsplit(url)
    host = f"[{origin.host}]" if ":" in origin.host else origin.host
    return urlunsplit(
        (origin.scheme, f"{host}:{origin.port}", parsed.path or "/", parsed.query, "")
    )


def _redirect_url(base: str, location: str | None) -> str:
    if (
        not location
        or "\\" in location
        or "#" in location
        or any(
            char.isspace() or ord(char) < 32 or ord(char) == 127 for char in location
        )
    ):
        raise RetrievalError("External retrieval returned an invalid redirect")
    return urljoin(base, location)


async def _read_body(body: AsyncIterator[bytes], limit: int) -> bytes:
    content = bytearray()
    async for chunk in body:
        if len(chunk) > limit - len(content):
            raise RetrievalError("External response exceeds its byte limit")
        content.extend(chunk)
    return bytes(content)
