from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest

from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    CredentialStatus,
    SecretLocator,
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
