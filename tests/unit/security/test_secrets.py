import asyncio
import pickle
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    CredentialStatus,
    SecretAccess,
    SecretLocator,
)
from extractflowia.security.secrets import (
    SecretAccessDenied,
    SecretManager,
    SecretUnavailable,
    SecretValue,
)

REFERENCE = CredentialReference(CredentialId(uuid4()), 2)
LOCATOR = SecretLocator("test-provider", "record-1")
METADATA = CredentialMetadata(
    REFERENCE, CredentialCategory.AI_PROVIDER, "service-1", LOCATOR
)
ACCESS = SecretAccess("actor-1", "extract", CredentialCategory.AI_PROVIDER, "service-1")
TEST_VALUE = b"fixture value"


class Reader:
    def __init__(
        self, result: CredentialMetadata | None = METADATA, *, fails: bool = False
    ) -> None:
        self.result = result
        self.fails = fails

    async def get(self, reference: CredentialReference) -> CredentialMetadata | None:
        assert reference == REFERENCE
        if self.fails:
            raise RuntimeError(TEST_VALUE)
        return self.result


class Authorization:
    def __init__(self, *, allowed: bool = True, fails: bool = False) -> None:
        self.allowed = allowed
        self.fails = fails
        self.calls: list[tuple[SecretAccess, CredentialMetadata]] = []

    async def allows(
        self, access: SecretAccess, credential: CredentialMetadata
    ) -> bool:
        self.calls.append((access, credential))
        if self.fails:
            raise RuntimeError(TEST_VALUE)
        return self.allowed


class Provider:
    def __init__(self, *, fails: bool = False) -> None:
        self.fails = fails
        self.calls: list[tuple[SecretLocator, int]] = []

    async def resolve(self, locator: SecretLocator, version: int) -> SecretValue:
        self.calls.append((locator, version))
        if self.fails:
            raise RuntimeError(TEST_VALUE)
        return SecretValue(TEST_VALUE)


def test_resolves_only_the_authorized_version_without_caching() -> None:
    provider = Provider()
    authorization = Authorization()
    manager = SecretManager(Reader(), authorization, {LOCATOR.provider: provider})

    for _ in range(2):
        assert asyncio.run(manager.resolve(REFERENCE, ACCESS)).reveal() == TEST_VALUE

    assert authorization.calls == [(ACCESS, METADATA)] * 2
    assert provider.calls == [(LOCATOR, REFERENCE.version)] * 2


@pytest.mark.parametrize(
    ("metadata", "access"),
    [
        (None, ACCESS),
        (replace(METADATA, reference=replace(REFERENCE, version=3)), ACCESS),
        (replace(METADATA, revoked_at=datetime(2025, 1, 1, tzinfo=UTC)), ACCESS),
        (replace(METADATA, expires_at=datetime(2025, 1, 1, tzinfo=UTC)), ACCESS),
        (replace(METADATA, status=CredentialStatus.STAGED), ACCESS),
        (replace(METADATA, status=CredentialStatus.DISABLED), ACCESS),
        (METADATA, replace(ACCESS, service_id="service-2")),
        (METADATA, replace(ACCESS, category=CredentialCategory.DATABASE)),
    ],
)
def test_mismatched_or_inactive_credentials_never_reach_provider(
    metadata: CredentialMetadata | None, access: SecretAccess
) -> None:
    provider = Provider()
    authorization = Authorization()
    manager = SecretManager(
        Reader(metadata), authorization, {LOCATOR.provider: provider}
    )

    with pytest.raises(SecretAccessDenied):
        asyncio.run(manager.resolve(REFERENCE, access))

    assert authorization.calls == []
    assert provider.calls == []


@pytest.mark.parametrize("authorization_fails", [False, True])
def test_policy_denial_or_failure_never_reaches_provider(
    authorization_fails: bool,
) -> None:
    provider = Provider()
    manager = SecretManager(
        Reader(),
        Authorization(allowed=False, fails=authorization_fails),
        {LOCATOR.provider: provider},
    )

    with pytest.raises(SecretAccessDenied) as failure:
        asyncio.run(manager.resolve(REFERENCE, ACCESS))

    assert failure.value.__context__ is None
    assert provider.calls == []


@pytest.mark.parametrize("missing_provider", [False, True])
def test_provider_errors_are_sanitized(missing_provider: bool) -> None:
    provider = Provider(fails=True)
    manager = SecretManager(
        Reader(),
        Authorization(),
        {} if missing_provider else {LOCATOR.provider: provider},
    )

    with pytest.raises(SecretUnavailable) as failure:
        asyncio.run(manager.resolve(REFERENCE, ACCESS))

    assert TEST_VALUE.decode() not in str(failure.value)
    assert failure.value.__context__ is None


def test_metadata_failure_does_not_contact_policy_or_provider() -> None:
    provider = Provider()
    authorization = Authorization()
    manager = SecretManager(
        Reader(fails=True), authorization, {LOCATOR.provider: provider}
    )

    with pytest.raises(SecretUnavailable) as failure:
        asyncio.run(manager.resolve(REFERENCE, ACCESS))

    assert failure.value.__context__ is None
    assert authorization.calls == []
    assert provider.calls == []


def test_secret_representation_is_redacted_and_pickle_is_refused() -> None:
    secret = SecretValue(TEST_VALUE)
    assert str(secret) == repr(secret) == "SecretValue(<redacted>)"
    with pytest.raises(TypeError, match="cannot be serialized"):
        pickle.dumps(secret)


def test_active_credential_lookup_cannot_cross_service_scope() -> None:
    class ActiveReader:
        async def get_active(self, credential_id: CredentialId) -> CredentialMetadata:
            assert credential_id == REFERENCE.id
            return replace(METADATA, service_id="another-service")

    provider = Provider()
    policy = Authorization()
    manager = SecretManager(
        Reader(),
        policy,
        {LOCATOR.provider: provider},
        active_credentials=ActiveReader(),
    )
    with pytest.raises(SecretAccessDenied):
        asyncio.run(manager.resolve_active(REFERENCE.id, ACCESS))
    assert policy.calls == []
    assert provider.calls == []
