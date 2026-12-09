import asyncio
import stat
from pathlib import Path
from uuid import uuid4

import pytest

from extractflowia.adapters.encrypted_secrets import (
    ENCRYPTED_LOCAL_PROVIDER,
    EncryptedLocalSecretProvider,
    SecretAlreadyStored,
)
from extractflowia.security.credentials import (
    CredentialId,
    CredentialReference,
    SecretLocator,
)
from extractflowia.security.encryption import CredentialEncryptionKey
from extractflowia.security.secrets import SecretUnavailable, SecretValue

REFERENCE = CredentialReference(CredentialId(uuid4()), 3)
KEY = CredentialEncryptionKey(2, SecretValue(bytes(range(32))))
VALUE = SecretValue(b"fictional local credential")


class KeyReader:
    def __init__(self, key: CredentialEncryptionKey | None = KEY) -> None:
        self.key = key
        self.versions: list[int] = []

    async def get(self, version: int) -> CredentialEncryptionKey | None:
        self.versions.append(version)
        return self.key


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    mount = tmp_path / "private"
    mount.mkdir(mode=0o700)
    return mount


def test_ciphertext_is_private_and_resolves_with_separate_key(directory: Path) -> None:
    keys = KeyReader()
    provider = EncryptedLocalSecretProvider(directory, keys)
    locator = asyncio.run(provider.store(REFERENCE, VALUE, KEY.version))

    [record] = list(directory.iterdir())
    assert stat.S_IMODE(record.stat().st_mode) == 0o600
    data = record.read_bytes()
    assert VALUE.reveal() not in data
    assert KEY.material.reveal() not in data
    assert keys.versions == [KEY.version]

    reopened = EncryptedLocalSecretProvider(directory, keys)
    assert (
        asyncio.run(reopened.resolve(locator, REFERENCE.version)).reveal()
        == VALUE.reveal()
    )
    assert keys.versions == [KEY.version, KEY.version]


def test_concurrent_storage_never_overwrites_an_existing_version(
    directory: Path,
) -> None:
    provider = EncryptedLocalSecretProvider(directory, KeyReader())
    second = SecretValue(b"another fictional value")

    async def compete() -> tuple[
        SecretLocator | BaseException, SecretLocator | BaseException
    ]:
        return await asyncio.gather(
            provider.store(REFERENCE, VALUE, KEY.version),
            provider.store(REFERENCE, second, KEY.version),
            return_exceptions=True,
        )

    results = asyncio.run(compete())
    assert sum(isinstance(result, SecretAlreadyStored) for result in results) == 1
    winning_index = next(
        i for i, result in enumerate(results) if isinstance(result, SecretLocator)
    )
    locator = results[winning_index]
    assert isinstance(locator, SecretLocator)
    winning_value = (VALUE, second)[winning_index]
    assert (
        asyncio.run(provider.resolve(locator, REFERENCE.version)).reveal()
        == winning_value.reveal()
    )
    assert len(list(directory.iterdir())) == 1


def test_missing_key_does_not_destroy_encrypted_record(directory: Path) -> None:
    keys = KeyReader()
    provider = EncryptedLocalSecretProvider(directory, keys)
    locator = asyncio.run(provider.store(REFERENCE, VALUE, KEY.version))
    keys.key = None
    [record] = list(directory.iterdir())
    original = record.read_bytes()

    with pytest.raises(SecretUnavailable, match="key unavailable"):
        asyncio.run(provider.resolve(locator, REFERENCE.version))
    assert record.read_bytes() == original


@pytest.mark.parametrize("alteration", ["truncate", "swap", "permissions", "symlink"])
def test_modified_or_unsafe_records_are_rejected(
    directory: Path, alteration: str
) -> None:
    provider = EncryptedLocalSecretProvider(directory, KeyReader())
    locator = asyncio.run(provider.store(REFERENCE, VALUE, KEY.version))
    [record] = list(directory.iterdir())
    if alteration == "truncate":
        record.write_bytes(b"EFS1")
    elif alteration == "swap":
        other = CredentialReference(CredentialId(uuid4()), REFERENCE.version)
        asyncio.run(provider.store(other, SecretValue(b"other fixture"), KEY.version))
        record.write_bytes(
            (directory / f"{other.id.hex}.{other.version}.secret").read_bytes()
        )
    elif alteration == "permissions":
        record.chmod(0o644)
    else:
        target = directory.parent / "outside"
        target.write_bytes(record.read_bytes())
        record.unlink()
        record.symlink_to(target)

    with pytest.raises(SecretUnavailable) as failure:
        asyncio.run(provider.resolve(locator, REFERENCE.version))
    assert failure.value.__context__ is None


def test_untrusted_locator_cannot_select_a_path(directory: Path) -> None:
    keys = KeyReader()
    provider = EncryptedLocalSecretProvider(directory, keys)
    with pytest.raises(SecretUnavailable):
        asyncio.run(
            provider.resolve(
                SecretLocator(ENCRYPTED_LOCAL_PROVIDER, "../outside"), REFERENCE.version
            )
        )
    assert keys.versions == []


def test_storage_rejects_directory_with_group_access(directory: Path) -> None:
    directory.chmod(0o750)
    provider = EncryptedLocalSecretProvider(directory, KeyReader())
    with pytest.raises(SecretUnavailable):
        asyncio.run(provider.store(REFERENCE, VALUE, KEY.version))
    assert list(directory.iterdir()) == []


def test_storage_enforces_limit_before_writing(directory: Path) -> None:
    provider = EncryptedLocalSecretProvider(directory, KeyReader(), max_secret_bytes=2)
    with pytest.raises(ValueError, match="byte limit"):
        asyncio.run(provider.store(REFERENCE, VALUE, KEY.version))
    assert list(directory.iterdir()) == []


def test_unavailable_key_never_creates_an_unreadable_record(directory: Path) -> None:
    provider = EncryptedLocalSecretProvider(directory, KeyReader(None))
    with pytest.raises(SecretUnavailable, match="key unavailable"):
        asyncio.run(provider.store(REFERENCE, VALUE, KEY.version))
    assert list(directory.iterdir()) == []
