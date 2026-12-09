import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from ipaddress import ip_address

import pytest

from extractflowia.security.egress import (
    Address,
    DestinationDenied,
    HttpOrigin,
    OutboundPolicy,
)
from extractflowia.security.retrieval import (
    ApprovedDestination,
    AuthorizedRetriever,
    RetrievalError,
    RetrievalLimits,
    RetrievalResponse,
)

ORIGIN = HttpOrigin.from_url("https://research.example")
SECOND = HttpOrigin.from_url("https://another.example")
GLOBAL = ip_address("93.184.216.34")
LIMITS = RetrievalLimits(max_bytes=6, timeout_seconds=1, max_redirects=2)
POLICY = OutboundPolicy(frozenset({ORIGIN, SECOND}))


class Resolver:
    def __init__(self, answers: dict[HttpOrigin, tuple[Address, ...]]) -> None:
        self.answers = answers
        self.calls: list[HttpOrigin] = []

    async def resolve(self, origin: HttpOrigin) -> tuple[Address, ...]:
        self.calls.append(origin)
        return self.answers[origin]


@dataclass(frozen=True)
class Reply:
    status: int
    chunks: tuple[bytes, ...] = ()
    location: str | None = None


class Transport:
    def __init__(self, *replies: Reply) -> None:
        self.replies = iter(replies)
        self.calls: list[ApprovedDestination] = []
        self.chunks_read: list[bytes] = []
        self.closed = 0

    @asynccontextmanager
    async def open_get(
        self, destination: ApprovedDestination
    ) -> AsyncIterator[RetrievalResponse]:
        self.calls.append(destination)
        reply = next(self.replies)

        async def body() -> AsyncIterator[bytes]:
            for chunk in reply.chunks:
                self.chunks_read.append(chunk)
                yield chunk

        try:
            yield RetrievalResponse(reply.status, body(), reply.location)
        finally:
            self.closed += 1


def test_redirect_reauthorizes_and_pins_each_hop() -> None:
    resolver = Resolver({ORIGIN: (GLOBAL,), SECOND: (ip_address("1.1.1.1"),)})
    transport = Transport(
        Reply(302, (b"ignored",), "https://another.example/new"),
        Reply(200, (b"part", b"42")),
    )
    retrieval = AuthorizedRetriever(POLICY, resolver, transport)
    result = asyncio.run(retrieval.get("https://research.example/start", LIMITS))

    assert result.body == b"part42"
    assert result.url == "https://another.example:443/new"
    assert resolver.calls == [ORIGIN, SECOND]
    assert transport.calls[0].addresses == (GLOBAL,)
    assert transport.calls[1].addresses == (ip_address("1.1.1.1"),)
    assert transport.chunks_read == [b"part", b"42"]
    assert transport.closed == 2


def test_unauthorized_redirect_never_reaches_dns_or_transport() -> None:
    resolver = Resolver({ORIGIN: (GLOBAL,)})
    transport = Transport(Reply(302, location="https://unauthorized.example"))
    retrieval = AuthorizedRetriever(POLICY, resolver, transport)
    with pytest.raises(DestinationDenied):
        asyncio.run(retrieval.get("https://research.example", LIMITS))

    assert resolver.calls == [ORIGIN]
    assert len(transport.calls) == transport.closed == 1


def test_redirect_dns_with_a_private_answer_never_opens_second_connection() -> None:
    resolver = Resolver({ORIGIN: (GLOBAL,), SECOND: (GLOBAL, ip_address("10.0.0.1"))})
    transport = Transport(Reply(302, location="//another.example"))
    retrieval = AuthorizedRetriever(POLICY, resolver, transport)
    with pytest.raises(DestinationDenied):
        asyncio.run(retrieval.get("https://research.example", LIMITS))

    assert resolver.calls == [ORIGIN, SECOND]
    assert len(transport.calls) == 1


def test_relative_redirect_keeps_origin_and_rechecks_addresses() -> None:
    resolver = Resolver({ORIGIN: (GLOBAL,)})
    transport = Transport(Reply(301, location="../next"), Reply(200, (b"final",)))
    result = asyncio.run(
        AuthorizedRetriever(POLICY, resolver, transport).get(
            "https://research.example/a/start", LIMITS
        )
    )
    assert result.url == "https://research.example:443/next"
    assert resolver.calls == [ORIGIN, ORIGIN]


@pytest.mark.parametrize(
    ("location", "redirects", "message"),
    [
        ("/", 2, "loop"),
        ("/next", 0, "redirect limit"),
        ("\t/next", 1, "invalid redirect"),
        (None, 1, "invalid redirect"),
    ],
)
def test_invalid_or_excessive_redirects_stop_before_next_connection(
    location: str | None, redirects: int, message: str
) -> None:
    resolver = Resolver({ORIGIN: (GLOBAL,)})
    transport = Transport(Reply(302, location=location))
    retrieval = AuthorizedRetriever(POLICY, resolver, transport)
    with pytest.raises(RetrievalError, match=message):
        asyncio.run(
            retrieval.get("https://research.example", RetrievalLimits(6, 1, redirects))
        )
    assert len(transport.calls) == transport.closed == 1


def test_oversized_response_is_closed_before_reading_another_chunk() -> None:
    resolver = Resolver({ORIGIN: (GLOBAL,)})
    transport = Transport(Reply(200, (b"1234", b"567", b"unused")))
    with pytest.raises(RetrievalError, match="byte limit"):
        asyncio.run(
            AuthorizedRetriever(POLICY, resolver, transport).get(
                "https://research.example", LIMITS
            )
        )
    assert transport.chunks_read == [b"1234", b"567"]
    assert transport.closed == 1


def test_deadline_applies_to_dns_resolution() -> None:
    class SlowResolver:
        async def resolve(self, origin: HttpOrigin) -> tuple[Address, ...]:
            await asyncio.Event().wait()
            return (GLOBAL,)

    transport = Transport()
    retrieval = AuthorizedRetriever(POLICY, SlowResolver(), transport)
    with pytest.raises(RetrievalError, match="timed out") as failure:
        asyncio.run(
            retrieval.get("https://research.example", RetrievalLimits(6, 0.01, 0))
        )
    assert failure.value.__context__ is None
    assert transport.calls == []


def test_deadline_closes_the_response_during_a_stalled_body() -> None:
    closed = False

    class StalledTransport:
        @asynccontextmanager
        async def open_get(
            self, destination: ApprovedDestination
        ) -> AsyncIterator[RetrievalResponse]:
            nonlocal closed

            async def body() -> AsyncIterator[bytes]:
                yield b"first"
                await asyncio.Event().wait()

            try:
                yield RetrievalResponse(200, body())
            finally:
                closed = True

    resolver = Resolver({ORIGIN: (GLOBAL,)})
    retrieval = AuthorizedRetriever(POLICY, resolver, StalledTransport())
    with pytest.raises(RetrievalError, match="timed out"):
        asyncio.run(
            retrieval.get("https://research.example", RetrievalLimits(6, 0.01, 0))
        )
    assert closed
