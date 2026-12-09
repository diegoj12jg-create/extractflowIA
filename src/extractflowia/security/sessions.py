"""Issue and validate revocable sessions after application authentication."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from secrets import token_urlsafe
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.temporal import timestamp_utc

from .authorization import Principal, PrincipalKind
from .secrets import SecretValue

_TOKEN_BYTES = 32
_TOKEN_FORMAT = re.compile(rb"[A-Za-z0-9_-]{43}")


class InvalidSession(PermissionError):
    """The bearer token does not identify an active session."""


class SessionUnavailable(RuntimeError):
    """The trusted session store could not complete its operation."""


@dataclass(frozen=True, slots=True)
class SessionRecord:
    id: UUID
    principal: Principal
    token_digest: bytes = field(repr=False)
    issued_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.principal.kind is not PrincipalKind.USER:
            raise ValueError("Application sessions require a user principal")
        if (
            type(self.token_digest) is not bytes
            or len(self.token_digest) != sha256().digest_size
        ):
            raise ValueError("Invalid session token digest")
        for name in ("issued_at", "expires_at", "revoked_at"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, timestamp_utc(value))
        if self.expires_at <= self.issued_at:
            raise ValueError("A session must expire after issuance")
        if self.revoked_at is not None and self.revoked_at < self.issued_at:
            raise ValueError("Session revocation cannot predate issuance")


@dataclass(frozen=True, slots=True)
class IssuedSession:
    id: UUID
    expires_at: datetime
    token: SecretValue = field(repr=False)


class SessionStore(Protocol):
    async def create(self, session: SessionRecord) -> None:
        """Insert one session with a unique digest or fail."""
        ...

    async def find(self, digest: bytes) -> SessionRecord | None: ...

    async def revoke(self, digest: bytes, revoked_at: datetime) -> None:
        """Revoke an existing digest atomically and preserve its first revocation time."""
        ...


def _now() -> datetime:
    return datetime.now(UTC)


class SessionService:
    """Manage session tokens without giving the session store bearer credentials."""

    def __init__(
        self,
        store: SessionStore,
        lifetime: timedelta,
        *,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        if lifetime <= timedelta(0):
            raise ValueError("Session lifetime must be positive")
        self._store = store
        self._lifetime = lifetime
        self._clock = clock

    async def issue_for_authenticated_user(self, principal: Principal) -> IssuedSession:
        """Called by the application only after credentials have been verified."""
        if principal.kind is not PrincipalKind.USER:
            raise ValueError("Application sessions require a user principal")
        now = timestamp_utc(self._clock())
        token = token_urlsafe(_TOKEN_BYTES).encode("ascii")
        record = SessionRecord(
            uuid4(), principal, sha256(token).digest(), now, now + self._lifetime
        )
        try:
            await self._store.create(record)
        except Exception:
            pass
        else:
            return IssuedSession(record.id, record.expires_at, SecretValue(token))
        raise SessionUnavailable("Unable to create a session")

    async def authenticate(self, token: bytes) -> Principal:
        digest = _token_digest(token)
        if digest is None:
            raise InvalidSession("Session is not active")
        try:
            record = await self._store.find(digest)
        except Exception:
            pass
        else:
            now = timestamp_utc(self._clock())
            if (
                record is not None
                and compare_digest(record.token_digest, digest)
                and record.revoked_at is None
                and record.issued_at <= now < record.expires_at
            ):
                return record.principal
        raise InvalidSession("Session is not active")

    async def logout(self, token: bytes) -> None:
        digest = _token_digest(token)
        if digest is None:
            return
        try:
            await self._store.revoke(digest, timestamp_utc(self._clock()))
        except Exception:
            pass
        else:
            return
        raise SessionUnavailable("Unable to revoke the session")


def _token_digest(token: bytes) -> bytes | None:
    if (
        type(token) is not bytes
        or len(token) != 43
        or _TOKEN_FORMAT.fullmatch(token) is None
    ):
        return None
    return sha256(token).digest()
