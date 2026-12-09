import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

import pytest

from extractflowia.security.authorization import Principal, PrincipalKind
from extractflowia.security.sessions import (
    InvalidSession,
    SessionRecord,
    SessionService,
    SessionUnavailable,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)
LIFETIME = timedelta(minutes=20)
USER = Principal(uuid4(), PrincipalKind.USER)


class Store:
    def __init__(self) -> None:
        self.records: dict[bytes, SessionRecord] = {}
        self.reads: list[bytes] = []
        self.revocations: list[bytes] = []
        self.failure = False

    async def create(self, session: SessionRecord) -> None:
        if self.failure:
            raise RuntimeError("sensitive fixture")
        assert session.token_digest not in self.records
        self.records[session.token_digest] = session

    async def find(self, digest: bytes) -> SessionRecord | None:
        self.reads.append(digest)
        if self.failure:
            raise RuntimeError("sensitive fixture")
        return self.records.get(digest)

    async def revoke(self, digest: bytes, revoked_at: datetime) -> None:
        self.revocations.append(digest)
        if self.failure:
            raise RuntimeError("sensitive fixture")
        record = self.records.get(digest)
        if record is not None and record.revoked_at is None:
            self.records[digest] = replace(record, revoked_at=revoked_at)


def test_issuing_sessions_stores_only_token_digests() -> None:
    store = Store()
    service = SessionService(store, LIFETIME, clock=lambda: NOW)
    first = asyncio.run(service.issue_for_authenticated_user(USER))
    second = asyncio.run(service.issue_for_authenticated_user(USER))
    token = first.token.reveal()
    digest = sha256(token).digest()

    assert first.id != second.id
    assert token != second.token.reveal()
    assert token not in store.records
    assert store.records[digest].id == first.id
    assert token.decode() not in repr(first)
    assert repr(digest) not in repr(store.records[digest])
    assert asyncio.run(service.authenticate(token)) == USER


def test_session_expires_at_the_boundary_and_cannot_start_early() -> None:
    now = NOW
    store = Store()
    service = SessionService(store, LIFETIME, clock=lambda: now)
    session = asyncio.run(service.issue_for_authenticated_user(USER))
    token = session.token.reveal()

    now = NOW - timedelta(seconds=1)
    with pytest.raises(InvalidSession):
        asyncio.run(service.authenticate(token))

    now = session.expires_at - timedelta(microseconds=1)
    assert asyncio.run(service.authenticate(token)) == USER

    now = session.expires_at
    with pytest.raises(InvalidSession):
        asyncio.run(service.authenticate(token))


def test_logout_revokes_once_and_later_uses_are_denied() -> None:
    now = NOW
    store = Store()
    service = SessionService(store, LIFETIME, clock=lambda: now)
    token = asyncio.run(service.issue_for_authenticated_user(USER)).token.reveal()

    asyncio.run(service.logout(token))
    now += timedelta(seconds=1)
    asyncio.run(service.logout(token))
    assert store.records[sha256(token).digest()].revoked_at == NOW
    with pytest.raises(InvalidSession):
        asyncio.run(service.authenticate(token))


@pytest.mark.parametrize("token", [b"", b"too-short", b"?" * 43, b"a" * 1000])
def test_malformed_tokens_never_reach_the_store(token: bytes) -> None:
    store = Store()
    service = SessionService(store, LIFETIME)
    with pytest.raises(InvalidSession):
        asyncio.run(service.authenticate(token))
    asyncio.run(service.logout(token))
    assert store.reads == store.revocations == []


def test_store_failures_do_not_expose_tokens_or_diagnostics() -> None:
    store = Store()
    service = SessionService(store, LIFETIME)
    token = asyncio.run(service.issue_for_authenticated_user(USER)).token.reveal()
    store.failure = True

    with pytest.raises(InvalidSession) as invalid:
        asyncio.run(service.authenticate(token))
    with pytest.raises(SessionUnavailable) as issue:
        asyncio.run(service.issue_for_authenticated_user(USER))
    with pytest.raises(SessionUnavailable) as logout:
        asyncio.run(service.logout(token))

    for error in (invalid.value, issue.value, logout.value):
        assert error.__context__ is None
        assert "sensitive fixture" not in str(error)
        assert token.decode() not in str(error)


def test_service_principals_cannot_get_application_user_sessions() -> None:
    store = Store()
    service = SessionService(store, LIFETIME)
    with pytest.raises(ValueError, match="user principal"):
        asyncio.run(
            service.issue_for_authenticated_user(
                Principal(uuid4(), PrincipalKind.SERVICE)
            )
        )
    assert store.records == {}
