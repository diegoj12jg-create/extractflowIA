"""Authenticate application accounts before issuing a revocable session."""

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from .audit import AuditOutcome, SecurityAction, SecurityAuditEvent, SecurityAuditStore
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
        audit: SecurityAuditStore,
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
        self._audit = audit
        self._verification_slots = asyncio.BoundedSemaphore(max_verifications)

    async def sign_in(
        self,
        login_name: str,
        password: str,
        *,
        client_id: str,
        correlation_id: UUID | None = None,
    ) -> AuthenticatedLogin:
        """The caller supplies client and correlation identities from trusted request metadata."""
        try:
            decision = await self._authenticate(login_name, password, client_id)
        except Exception:
            # Return a single public failure response for bad credentials or store failures.
            decision = None

        try:
            actor = decision[0].principal if decision is not None else None
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.AUTHENTICATE,
                    AuditOutcome.APPROVED
                    if decision is not None
                    else AuditOutcome.DENIED,
                    correlation_id if correlation_id is not None else uuid4(),
                    actor,
                )
            )
            if decision is not None:
                account, verification = decision
                session = await self._sessions.issue_for_authenticated_user(
                    account.principal
                )
                return AuthenticatedLogin(
                    session, verification is PasswordVerification.VALID_REHASH_REQUIRED
                )
        except Exception:
            # Mandatory audit persistence precedes session issuance.
            pass
        raise AuthenticationDenied("Sign-in denied")

    async def _authenticate(
        self, login_name: str, password: str, client_id: str
    ) -> tuple[LoginAccount, PasswordVerification] | None:
        if not (
            login_name
            and len(login_name) <= 254
            and login_name == login_name.strip()
            and client_id
            and len(client_id) <= 254
            and client_id == client_id.strip()
            and await self._limiter.take_attempt(login_name, client_id) is True
        ):
            return None
        account = await self._accounts.find(login_name)
        if account is not None and (
            not account.active or account.login_name != login_name
        ):
            account = None
        stored = account.password_hash if account is not None else self._dummy_verifier
        verification = await self._verify(password, stored)
        if account is not None and verification in (
            PasswordVerification.VALID,
            PasswordVerification.VALID_REHASH_REQUIRED,
        ):
            return account, verification
        return None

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
