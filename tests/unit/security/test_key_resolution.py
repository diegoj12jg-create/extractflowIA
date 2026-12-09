import asyncio
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

from extractflowia.adapters.encrypted_secrets import (
    ENCRYPTED_LOCAL_PROVIDER,
    EncryptedLocalSecretProvider,
)
from extractflowia.adapters.mounted_secrets import (
    MOUNTED_PROVIDER,
    MountedSecretProvider,
)
from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    SecretAccess,
    SecretLocator,
)
from extractflowia.security.key_resolution import ManagedEncryptionKeys
from extractflowia.security.secrets import (
    SecretAccessDenied,
    SecretManager,
    SecretUnavailable,
    SecretValue,
)

KEY_REFERENCE = CredentialReference(CredentialId(uuid4()), 4)
CREDENTIAL_REFERENCE = CredentialReference(CredentialId(uuid4()), 1)
KEY_ACCESS = SecretAccess(
    "security-runtime", "read-key", CredentialCategory.ENCRYPTION, "vault"
)
CREDENTIAL_ACCESS = SecretAccess(
    "extract-worker", "extract", CredentialCategory.AI_PROVIDER, "model"
)


class MetadataReader:
    def __init__(self, metadata: CredentialMetadata) -> None:
        self.metadata = metadata
        self.reads: list[CredentialReference] = []

    async def get(self, reference: CredentialReference) -> CredentialMetadata | None:
        self.reads.append(reference)
        return self.metadata if self.metadata.reference == reference else None


class ScopedAuthorization:
    def __init__(self, allowed_access: SecretAccess) -> None:
        self.allowed_access = allowed_access

    async def allows(
        self, access: SecretAccess, credential: CredentialMetadata
    ) -> bool:
        return access == self.allowed_access


def _key_manager(
    mount: Path, *, category: CredentialCategory = CredentialCategory.ENCRYPTION
) -> tuple[SecretManager, MetadataReader]:
    locator = SecretLocator(MOUNTED_PROVIDER, "key")
    metadata = MetadataReader(
        CredentialMetadata(KEY_REFERENCE, category, "vault", locator)
    )
    provider = MountedSecretProvider(
        mount, {("key", KEY_REFERENCE.version): "fixture-key"}
    )
    manager = SecretManager(
        metadata, ScopedAuthorization(KEY_ACCESS), {MOUNTED_PROVIDER: provider}
    )
    return manager, metadata


def test_credential_uses_separate_authorized_key_store(tmp_path: Path) -> None:
    mount = tmp_path / "key-fixture"
    mount.mkdir(mode=0o700)
    key_file = mount / "fixture-key"
    key_file.write_bytes(bytes(range(32)))
    records = tmp_path / "records"
    records.mkdir(mode=0o700)

    key_manager, key_metadata = _key_manager(mount)
    keys = ManagedEncryptionKeys(key_manager, KEY_ACCESS, {1: KEY_REFERENCE})
    provider = EncryptedLocalSecretProvider(records, keys)
    secret = SecretValue(b"fictional provider credential")
    locator = asyncio.run(provider.store(CREDENTIAL_REFERENCE, secret, key_version=1))

    metadata = MetadataReader(
        CredentialMetadata(
            CREDENTIAL_REFERENCE, CredentialCategory.AI_PROVIDER, "model", locator
        )
    )
    manager = SecretManager(
        metadata,
        ScopedAuthorization(CREDENTIAL_ACCESS),
        {ENCRYPTED_LOCAL_PROVIDER: provider},
    )
    with pytest.raises(SecretAccessDenied):
        asyncio.run(
            manager.resolve(
                CREDENTIAL_REFERENCE, replace(CREDENTIAL_ACCESS, operation="export")
            )
        )
    assert key_metadata.reads == [KEY_REFERENCE]

    resolved = asyncio.run(manager.resolve(CREDENTIAL_REFERENCE, CREDENTIAL_ACCESS))
    assert resolved.reveal() == secret.reveal()
    assert key_metadata.reads == [KEY_REFERENCE] * 2
    assert [entry.name for entry in mount.iterdir()] == ["fixture-key"]
    [stored_file] = list(records.iterdir())
    assert key_file.read_bytes() not in stored_file.read_bytes()


def test_unknown_keys_do_not_query_storage_and_wrong_category_is_rejected(
    tmp_path: Path,
) -> None:
    manager, metadata = _key_manager(tmp_path, category=CredentialCategory.AI_PROVIDER)
    keys = ManagedEncryptionKeys(manager, KEY_ACCESS, {1: KEY_REFERENCE})
    assert asyncio.run(keys.get(2)) is None
    assert asyncio.run(keys.get(True)) is None
    assert metadata.reads == []
    with pytest.raises(SecretAccessDenied):
        asyncio.run(keys.get(1))


def test_invalid_key_material_and_ambiguous_bindings_are_rejected(
    tmp_path: Path,
) -> None:
    (tmp_path / "fixture-key").write_bytes(b"wrong length")
    manager, _ = _key_manager(tmp_path)
    with pytest.raises(ValueError, match="distinct"):
        ManagedEncryptionKeys(manager, KEY_ACCESS, {1: KEY_REFERENCE, 2: KEY_REFERENCE})
    with pytest.raises(ValueError, match="encryption credential scope"):
        ManagedEncryptionKeys(manager, CREDENTIAL_ACCESS, {1: KEY_REFERENCE})

    keys = ManagedEncryptionKeys(manager, KEY_ACCESS, {1: KEY_REFERENCE})
    with pytest.raises(SecretUnavailable, match="Encryption key unavailable"):
        asyncio.run(keys.get(1))
