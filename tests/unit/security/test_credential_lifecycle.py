import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest

from extractflowia.adapters.environment_secrets import EnvironmentSecretProvider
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
    VALIDATE_CREDENTIAL,
    SecretAccessDenied,
    SecretManager,
    SecretUnavailable,
    SecretValue,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)
CURRENT = CredentialMetadata(
    CredentialReference(CredentialId(uuid4()), 4),
    CredentialCategory.AI_PROVIDER,
    "provider-connection",
    SecretLocator("environment", "current"),
    registered_at=NOW - timedelta(days=1),
)
NEXT_LOCATOR = SecretLocator("environment", "replacement")


def test_rotation_keeps_prior_identity_and_requires_validation_before_activation() -> (
    None
):
    staged = CURRENT.stage_replacement(NEXT_LOCATOR, NOW)
    assert staged.reference.id == CURRENT.reference.id
    assert staged.reference.version == 5
    assert staged.locator == NEXT_LOCATOR
    assert CURRENT.allows_new_use_at(NOW)
    assert not staged.allows_new_use_at(NOW)

    with pytest.raises(ValueError, match="validated"):
        staged.activate(NOW)

    active = staged.record_validation(NOW).activate(NOW)
    assert active.allows_new_use_at(NOW)
    assert active.status is CredentialStatus.ACTIVE
    assert staged.status is CredentialStatus.STAGED


def test_revocation_preserves_history_and_is_idempotent() -> None:
    local_time = NOW.astimezone(timezone(timedelta(hours=-5)))
    revoked = CURRENT.revoke(local_time)
    assert revoked.revoked_at == NOW
    assert revoked.revoked_at is not None and revoked.revoked_at.tzinfo is UTC
    assert revoked.reference == CURRENT.reference
    assert revoked.locator == CURRENT.locator
    assert not revoked.allows_new_use_at(NOW)
    assert revoked.revoke(NOW + timedelta(hours=1)) is revoked
    assert CURRENT.revoked_at is None


def test_rotation_rejects_invalid_chronology_and_expired_replacements() -> None:
    with pytest.raises(ValueError, match="valid after registration"):
        CURRENT.stage_replacement(NEXT_LOCATOR, NOW, expires_at=NOW)

    expiry = NOW + timedelta(hours=1)
    staged = CURRENT.stage_replacement(NEXT_LOCATOR, NOW, expires_at=expiry)
    with pytest.raises(ValueError, match="predate registration"):
        staged.record_validation(NOW - timedelta(seconds=1))
    with pytest.raises(ValueError, match="expired"):
        staged.record_validation(expiry)

    checked = staged.record_validation(NOW + timedelta(seconds=1))
    with pytest.raises(ValueError, match="Activation"):
        checked.activate(NOW)
    with pytest.raises(ValueError, match="Activation"):
        checked.activate(expiry)
    with pytest.raises(ValueError, match="Activation"):
        checked.revoke(NOW + timedelta(seconds=2)).activate(NOW + timedelta(seconds=3))


def test_disabled_credentials_are_unavailable_without_external_revocation() -> None:
    disabled = replace(CURRENT, status=CredentialStatus.DISABLED)
    assert disabled.revoked_at is None
    assert not disabled.allows_new_use_at(NOW)


def test_protected_rotation_keeps_active_secret_until_replacement_validates() -> None:
    async def scenario() -> None:
        now = datetime.now(UTC)
        staged = CURRENT.stage_replacement(NEXT_LOCATOR, now)
        records = {CURRENT.reference: CURRENT, staged.reference: staged}
        use = SecretAccess("fixture", "extract", CURRENT.category, CURRENT.service_id)
        validation = replace(use, operation=VALIDATE_CREDENTIAL)
        values = {
            "FIXTURE_CURRENT": "old fixture secret",
            "FIXTURE_NEXT": "new fixture secret",
        }
        reads: list[str] = []

        def read(name: str) -> str | None:
            reads.append(name)
            return values.get(name)

        provider = EnvironmentSecretProvider(
            {
                (CURRENT.locator.key, CURRENT.reference.version): "FIXTURE_CURRENT",
                (staged.locator.key, staged.reference.version): "FIXTURE_NEXT",
            },
            read,
        )

        class Reader:
            async def get(
                self, reference: CredentialReference
            ) -> CredentialMetadata | None:
                return records.get(reference)

        class Policy:
            async def allows(
                self, access: SecretAccess, credential: CredentialMetadata
            ) -> bool:
                return access == (
                    validation if credential.status is CredentialStatus.STAGED else use
                )

        async def check(secret: SecretValue) -> bool:
            return secret.reveal() == b"new fixture secret"

        async def reject(secret: SecretValue) -> bool:
            raise RuntimeError(secret.reveal().decode())

        manager = SecretManager(
            Reader(), Policy(), {CURRENT.locator.provider: provider}
        )
        with pytest.raises(SecretAccessDenied):
            await manager.resolve(staged.reference, use)
        with pytest.raises(SecretAccessDenied):
            await manager.validate_staged(staged.reference, use, check)
        with pytest.raises(SecretAccessDenied):
            await manager.validate_staged(
                staged.reference, replace(validation, actor_id="other"), check
            )
        with pytest.raises(SecretAccessDenied):
            await manager.validate_staged(CURRENT.reference, validation, check)
        with pytest.raises(SecretAccessDenied):
            await manager.resolve(CURRENT.reference, validation)
        assert reads == []

        with pytest.raises(SecretUnavailable, match="did not succeed") as error:
            await manager.validate_staged(staged.reference, validation, reject)
        assert error.value.__context__ is None
        assert records[staged.reference].validated_at is None
        assert (
            await manager.resolve(CURRENT.reference, use)
        ).reveal() == b"old fixture secret"

        validated = await manager.validate_staged(staged.reference, validation, check)
        assert validated.status is CredentialStatus.STAGED
        assert records[staged.reference] is staged
        records[staged.reference] = validated.activate(datetime.now(UTC))
        records[CURRENT.reference] = CURRENT.revoke(datetime.now(UTC))
        assert (
            await manager.resolve(staged.reference, use)
        ).reveal() == b"new fixture secret"
        with pytest.raises(SecretAccessDenied):
            await manager.resolve(CURRENT.reference, use)
        assert reads == [
            "FIXTURE_NEXT",
            "FIXTURE_CURRENT",
            "FIXTURE_NEXT",
            "FIXTURE_NEXT",
        ]

    asyncio.run(scenario())
