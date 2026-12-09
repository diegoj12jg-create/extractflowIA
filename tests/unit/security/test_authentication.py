import asyncio
from dataclasses import replace
from datetime import timedelta
from threading import Event
from uuid import uuid4

import pytest

from extractflowia.security.authentication import (
    AuthenticationDenied,
    AuthenticationService,
    LoginAccount,
)
from extractflowia.security.authorization import Principal, PrincipalKind
from extractflowia.security.passwords import (
    PasswordCredentials,
    PasswordHash,
    PasswordVerification,
)
from extractflowia.security.sessions import SessionRecord, SessionService

USER = Principal(uuid4(), PrincipalKind.USER)
LOGIN = "fixture-user"
PASSWORD = "fictional login password"
CLIENT = "fixture-client"


class Accounts:
    def __init__(self, account: LoginAccount | None, *, fails: bool = False) -> None:
        self.account = account
        self.fails = fails
        self.calls: list[str] = []

    async def find(self, login_name: str) -> LoginAccount | None:
        self.calls.append(login_name)
        if self.fails:
            raise RuntimeError("sensitive fixture")
        return self.account


class Limiter:
    def __init__(self, admitted: bool = True, *, fails: bool = False) -> None:
        self.admitted = admitted
        self.fails = fails
        self.calls: list[tuple[str, str]] = []

    async def take_attempt(self, login_name: str, client_id: str) -> bool:
        self.calls.append((login_name, client_id))
        if self.fails:
            raise RuntimeError("sensitive fixture")
        return self.admitted


class Sessions:
    def __init__(self, *, fails: bool = False) -> None:
        self.records: dict[bytes, SessionRecord] = {}
        self.fails = fails

    async def create(self, session: SessionRecord) -> None:
        if self.fails:
            raise RuntimeError("sensitive fixture")
        self.records[session.token_digest] = session

    async def find(self, digest: bytes) -> SessionRecord | None:
        return self.records.get(digest)

    async def revoke(self, digest: bytes, revoked_at: object) -> None:
        pytest.fail("Authentication must not revoke existing sessions")


class RecordingPasswords(PasswordCredentials):
    def __init__(self, verification: PasswordVerification) -> None:
        self.verification = verification
        self.calls: list[PasswordHash] = []

    def verify(self, password: str, stored: PasswordHash) -> PasswordVerification:
        self.calls.append(stored)
        return self.verification


@pytest.fixture(scope="module")
def account() -> LoginAccount:
    return LoginAccount(LOGIN, USER, PasswordCredentials().hash(PASSWORD), active=True)


@pytest.fixture(scope="module")
def dummy() -> PasswordHash:
    return PasswordCredentials().hash("fictional neutral verifier")


def _service(
    accounts: Accounts,
    limiter: Limiter,
    passwords: PasswordCredentials,
    sessions: Sessions,
    dummy: PasswordHash,
) -> AuthenticationService:
    return AuthenticationService(
        accounts,
        limiter,
        passwords,
        SessionService(sessions, timedelta(minutes=20)),
        dummy,
        max_verifications=1,
    )


def test_valid_password_issues_a_session_that_authenticates_the_user(
    account: LoginAccount, dummy: PasswordHash
) -> None:
    store = Sessions()
    limiter = Limiter()
    service = _service(Accounts(account), limiter, PasswordCredentials(), store, dummy)
    login = asyncio.run(service.sign_in(LOGIN, PASSWORD, client_id=CLIENT))
    session_manager = SessionService(store, timedelta(minutes=20))

    assert (
        asyncio.run(session_manager.authenticate(login.session.token.reveal())) == USER
    )
    assert login.password_rehash_required is False
    assert limiter.calls == [(LOGIN, CLIENT)]


def test_invalid_password_does_not_issue_a_session(
    account: LoginAccount, dummy: PasswordHash
) -> None:
    store = Sessions()
    service = _service(
        Accounts(account), Limiter(), PasswordCredentials(), store, dummy
    )
    with pytest.raises(AuthenticationDenied, match="Sign-in denied"):
        asyncio.run(service.sign_in(LOGIN, "wrong fixture", client_id=CLIENT))
    assert not store.records


@pytest.mark.parametrize("lookup", ["unknown", "disabled", "mismatched"])
def test_missing_or_inactive_accounts_never_issue_sessions_even_if_dummy_matches(
    lookup: str, account: LoginAccount, dummy: PasswordHash
) -> None:
    found = {
        "unknown": None,
        "disabled": replace(account, active=False),
        "mismatched": replace(account, login_name="different-account"),
    }[lookup]
    store = Sessions()
    passwords = RecordingPasswords(PasswordVerification.VALID)
    service = _service(Accounts(found), Limiter(), passwords, store, dummy)
    with pytest.raises(AuthenticationDenied, match="Sign-in denied"):
        asyncio.run(service.sign_in(LOGIN, PASSWORD, client_id=CLIENT))
    assert passwords.calls == [dummy]
    assert not store.records


@pytest.mark.parametrize("failure_at", ["limit", "limiter", "accounts", "sessions"])
def test_denied_attempts_and_dependency_failures_create_no_session(
    failure_at: str, account: LoginAccount, dummy: PasswordHash
) -> None:
    accounts = Accounts(account, fails=failure_at == "accounts")
    limiter = Limiter(admitted=failure_at != "limit", fails=failure_at == "limiter")
    passwords = RecordingPasswords(PasswordVerification.VALID)
    store = Sessions(fails=failure_at == "sessions")

    with pytest.raises(AuthenticationDenied) as error:
        asyncio.run(
            _service(accounts, limiter, passwords, store, dummy).sign_in(
                LOGIN, PASSWORD, client_id=CLIENT
            )
        )
    assert error.value.__context__ is None
    assert not store.records
    if failure_at in {"limit", "limiter"}:
        assert accounts.calls == []
    if failure_at != "sessions":
        assert passwords.calls == []


def test_rehash_signal_survives_a_valid_login(
    account: LoginAccount, dummy: PasswordHash
) -> None:
    passwords = RecordingPasswords(PasswordVerification.VALID_REHASH_REQUIRED)
    login = asyncio.run(
        _service(Accounts(account), Limiter(), passwords, Sessions(), dummy).sign_in(
            LOGIN, PASSWORD, client_id=CLIENT
        )
    )
    assert login.password_rehash_required


def test_cancelling_a_login_does_not_free_running_verification_capacity(
    account: LoginAccount, dummy: PasswordHash
) -> None:
    started = Event()
    release = Event()

    class SlowPasswords(RecordingPasswords):
        def verify(self, password: str, stored: PasswordHash) -> PasswordVerification:
            started.set()
            assert release.wait(2)
            return super().verify(password, stored)

    async def scenario() -> None:
        passwords = SlowPasswords(PasswordVerification.VALID)
        service = _service(Accounts(account), Limiter(), passwords, Sessions(), dummy)
        attempt = asyncio.create_task(
            service.sign_in(LOGIN, PASSWORD, client_id=CLIENT)
        )
        try:
            assert await asyncio.to_thread(started.wait, 1)
            attempt.cancel()
            with pytest.raises(asyncio.CancelledError):
                await attempt
            with pytest.raises(AuthenticationDenied):
                await service.sign_in(LOGIN, PASSWORD, client_id=CLIENT)
        finally:
            release.set()

    asyncio.run(scenario())
