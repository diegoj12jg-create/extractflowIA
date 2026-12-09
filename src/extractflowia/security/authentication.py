"""Authenticate application accounts before issuing a revocable session."""

import asyncio
from dataclasses import dataclass, field
from typing import Protocol

from .authorization import Principal, PrincipalKind
from .passwords import PasswordCredentials, PasswordHash, PasswordVerification
from .sessions import IssuedSession, SessionService


class AuthenticationDenied(PermissionError):
    """The login attempt did not establish a session."""


@dataclass(frozen=True, slots=True)
class LoginAccount:
    login_name: str = field(repr=False)
    principal: Principal
    password_hash: PasswordHash = field(repr=False)
    active: bool

    def __post_init__(self) -> None:
        if self.principal.kind is not PrincipalKind.USER or not self.login_name.strip():
            raise ValueError("Login accounts require a name and a user principal")


@dataclass(frozen=True, slots=True)
class AuthenticatedLogin:
    session: IssuedSession
    password_rehash_required: bool


class LoginAccountReader(Protocol):
    async def find(self, login_name: str) -> LoginAccount | None: ...


class LoginAttemptLimiter(Protocol):
    async def take_attempt(self, login_name: str, client_id: str) -> bool:
        """Atomically admit an attempt against account and trusted client budgets."""
        ...


class AuthenticationService:
    def __init__(
        self,
        accounts: LoginAccountReader,
        limiter: LoginAttemptLimiter,
        passwords: PasswordCredentials,
        sessions: SessionService,
        dummy_verifier: PasswordHash,
        *,
        max_verifications: int,
    ) -> None:
        if type(max_verifications) is not int or max_verifications < 1:
            raise ValueError(
                "The password verification limit must be a positive integer"
            )
        self._accounts = accounts
        self._limiter = limiter
        self._passwords = passwords
        self._sessions = sessions
        self._dummy_verifier = dummy_verifier
        self._verification_slots = asyncio.BoundedSemaphore(max_verifications)

    async def sign_in(
        self, login_name: str, password: str, *, client_id: str
    ) -> AuthenticatedLogin:
        """The caller supplies a client identity from trusted request metadata."""
        try:
            if (
                login_name
                and len(login_name) <= 254
                and login_name == login_name.strip()
                and client_id
                and len(client_id) <= 254
                and client_id == client_id.strip()
                and await self._limiter.take_attempt(login_name, client_id) is True
            ):
                account = await self._accounts.find(login_name)
                if account is not None and (
                    not account.active or account.login_name != login_name
                ):
                    account = None
                stored = (
                    account.password_hash
                    if account is not None
                    else self._dummy_verifier
                )
                verification = await self._verify(password, stored)
                if account is not None and verification in (
                    PasswordVerification.VALID,
                    PasswordVerification.VALID_REHASH_REQUIRED,
                ):
                    session = await self._sessions.issue_for_authenticated_user(
                        account.principal
                    )
                    return AuthenticatedLogin(
                        session,
                        verification is PasswordVerification.VALID_REHASH_REQUIRED,
                    )
        except Exception:
            # Authentication presents a single failure response even when a store is unavailable.
            pass
        raise AuthenticationDenied("Sign-in denied")

    async def _verify(
        self, password: str, stored: PasswordHash
    ) -> PasswordVerification:
        if self._verification_slots.locked():
            return PasswordVerification.INVALID
        await self._verification_slots.acquire()
        verification = asyncio.create_task(
            asyncio.to_thread(self._passwords.verify, password, stored)
        )
        verification.add_done_callback(self._finish_verification)
        # A cancelled request must not release capacity while its Argon2 call still runs.
        return await asyncio.shield(verification)

    def _finish_verification(
        self, verification: asyncio.Task[PasswordVerification]
    ) -> None:
        self._verification_slots.release()
        if not verification.cancelled():
            verification.exception()
