import asyncio
from dataclasses import replace
from uuid import uuid4

import pytest

from extractflowia.adapters.environment_secrets import (
    ENVIRONMENT_PROVIDER,
    EnvironmentSecretProvider,
)
from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    SecretAccess,
    SecretLocator,
)
from extractflowia.security.secrets import (
    SecretAccessDenied,
    SecretManager,
    SecretUnavailable,
)

LOCATOR = SecretLocator(ENVIRONMENT_PROVIDER, "connection")
REFERENCE = CredentialReference(CredentialId(uuid4()), 2)
METADATA = CredentialMetadata(
    REFERENCE, CredentialCategory.AI_PROVIDER, "model", LOCATOR
)
ACCESS = SecretAccess(
    "example-worker", "extract", CredentialCategory.AI_PROVIDER, "model"
)


class Reader:
    async def get(self, reference: CredentialReference) -> CredentialMetadata | None:
        return METADATA if reference == REFERENCE else None


class Authorization:
    async def allows(
        self, access: SecretAccess, credential: CredentialMetadata
    ) -> bool:
        return access == ACCESS and credential == METADATA


def test_manager_only_reads_environment_after_authorizing_operation() -> None:
    calls: list[str] = []

    def read_variable(name: str) -> str:
        calls.append(name)
        return "fixture credential"

    provider = EnvironmentSecretProvider(
        {("connection", 2): "FIXTURE_CURRENT"}, read_variable
    )
    manager = SecretManager(Reader(), Authorization(), {ENVIRONMENT_PROVIDER: provider})

    with pytest.raises(SecretAccessDenied):
        asyncio.run(manager.resolve(REFERENCE, replace(ACCESS, operation="export")))
    assert calls == []

    assert (
        asyncio.run(manager.resolve(REFERENCE, ACCESS)).reveal()
        == b"fixture credential"
    )
    assert calls == ["FIXTURE_CURRENT"]


def test_secret_versions_resolve_to_distinct_bindings() -> None:
    environment = {"FIXTURE_V1": "first", "FIXTURE_V2": "sécøŋd"}
    provider = EnvironmentSecretProvider(
        {("connection", 1): "FIXTURE_V1", ("connection", 2): "FIXTURE_V2"},
        environment.get,
    )

    assert asyncio.run(provider.resolve(LOCATOR, 1)).reveal() == b"first"
    assert asyncio.run(provider.resolve(LOCATOR, 2)).reveal() == "sécøŋd".encode()


@pytest.mark.parametrize(
    ("locator", "version"),
    [
        (SecretLocator(ENVIRONMENT_PROVIDER, "FIXTURE_CURRENT"), 2),
        (SecretLocator("another-provider", "connection"), 2),
        (LOCATOR, 1),
        (LOCATOR, True),
    ],
)
def test_unknown_bindings_do_not_read_arbitrary_variables(
    locator: SecretLocator, version: int
) -> None:
    def no_reads(name: str) -> str:
        pytest.fail("An unbound reference triggered an environment lookup")

    provider = EnvironmentSecretProvider(
        {("connection", 2): "FIXTURE_CURRENT"}, no_reads
    )
    with pytest.raises(SecretUnavailable):
        asyncio.run(provider.resolve(locator, version))


@pytest.mark.parametrize("value", [None, "", "\udcff"])
def test_missing_empty_or_unencodable_values_are_unavailable(value: str | None) -> None:
    provider = EnvironmentSecretProvider(
        {("connection", 2): "FIXTURE_CURRENT"}, lambda _name: value
    )
    with pytest.raises(SecretUnavailable) as failure:
        asyncio.run(provider.resolve(LOCATOR, 2))
    assert failure.value.__context__ is None


def test_environment_errors_are_sanitized() -> None:
    def fail(name: str) -> str:
        raise RuntimeError("sensitive fixture")

    provider = EnvironmentSecretProvider({("connection", 2): "FIXTURE_CURRENT"}, fail)
    with pytest.raises(SecretUnavailable) as failure:
        asyncio.run(provider.resolve(LOCATOR, 2))
    assert failure.value.__context__ is None
    assert "sensitive fixture" not in str(failure.value)


@pytest.mark.parametrize(
    "bindings",
    [
        {("connection", 0): "FIXTURE_V1"},
        {(" ", 1): "FIXTURE_V1"},
        {("connection", 1): "FIXTURE=V1"},
        {("connection", 1): "FIXTURE_V1", ("connection", 2): "FIXTURE_V1"},
    ],
)
def test_invalid_or_shared_variable_bindings_are_rejected(
    bindings: dict[tuple[str, int], str],
) -> None:
    with pytest.raises(ValueError):
        EnvironmentSecretProvider(bindings)
