"""Versioned encrypted credential records in a private local directory."""

import asyncio
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from secrets import token_hex
from struct import Struct
from struct import error as StructError
from typing import Protocol
from uuid import UUID

from extractflowia.security.credentials import (
    CredentialId,
    CredentialReference,
    SecretLocator,
)
from extractflowia.security.encryption import (
    CredentialEncryptionKey,
    EncryptedSecret,
    decrypt_secret,
    encrypt_secret,
)
from extractflowia.security.secrets import SecretUnavailable, SecretValue

ENCRYPTED_LOCAL_PROVIDER = "encrypted-local"
_HEADER = Struct(">4sBQ12s")
_MAGIC = b"EFS1"
_TAG_SIZE = 16


class EncryptionKeyReader(Protocol):
    """Resolve key material independently of the ciphertext directory."""

    async def get(self, version: int) -> CredentialEncryptionKey | None: ...


class SecretAlreadyStored(FileExistsError):
    """A credential version already has a protected record."""


class EncryptedLocalSecretProvider:
    """Store and resolve immutable encrypted records by credential ID and version."""

    def __init__(
        self,
        directory: Path,
        keys: EncryptionKeyReader,
        *,
        max_secret_bytes: int = 64 * 1024,
    ) -> None:
        if not directory.is_absolute():
            raise ValueError("The encrypted credential directory must be absolute")
        if type(max_secret_bytes) is not int or max_secret_bytes < 1:
            raise ValueError("The credential byte limit must be a positive integer")
        self._directory = directory
        self._keys = keys
        self._max_secret_bytes = max_secret_bytes

    async def store(
        self,
        reference: CredentialReference,
        secret: SecretValue,
        key_version: int,
    ) -> SecretLocator:
        if len(secret.reveal()) > self._max_secret_bytes:
            raise ValueError("Credential exceeds the storage byte limit")
        if type(key_version) is not int or not 1 <= key_version < 2**64:
            raise ValueError(
                "Credential encryption key version is outside the storage limits"
            )
        key = await self._read_key(key_version)
        encrypted = encrypt_secret(reference, secret, key)
        try:
            payload = (
                _HEADER.pack(
                    _MAGIC,
                    encrypted.format_version,
                    encrypted.key_version,
                    encrypted.nonce,
                )
                + encrypted.ciphertext
            )
        except StructError:
            raise ValueError("Credential exceeds the storage format limits") from None
        await asyncio.to_thread(self._write_record, _record_name(reference), payload)
        return SecretLocator(ENCRYPTED_LOCAL_PROVIDER, str(reference.id))

    async def resolve(self, locator: SecretLocator, version: int) -> SecretValue:
        if locator.provider != ENCRYPTED_LOCAL_PROVIDER:
            raise SecretUnavailable("Encrypted credential unavailable")
        try:
            credential_id = CredentialId(UUID(locator.key))
            if str(credential_id) != locator.key:
                raise ValueError("Use a canonical credential ID")
            reference = CredentialReference(credential_id, version)
        except ValueError:
            pass
        else:
            encrypted = await asyncio.to_thread(
                self._read_record, _record_name(reference)
            )
            key = await self._read_key(encrypted.key_version)
            return decrypt_secret(reference, encrypted, key)
        raise SecretUnavailable("Encrypted credential unavailable")

    async def _read_key(self, version: int) -> CredentialEncryptionKey:
        try:
            key = await self._keys.get(version)
            if isinstance(key, CredentialEncryptionKey) and key.version == version:
                return key
        except Exception:
            # Key readers may include sensitive details in diagnostic messages.
            pass
        raise SecretUnavailable("Encrypted credential key unavailable")

    def _write_record(self, name: str, payload: bytes) -> None:
        try:
            with self._open_directory() as directory:
                temporary = f".pending-{token_hex(16)}"
                handle = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                    dir_fd=directory,
                )
                try:
                    try:
                        with os.fdopen(handle, "wb", closefd=False) as stream:
                            stream.write(payload)
                            stream.flush()
                            os.fsync(handle)
                    finally:
                        os.close(handle)
                    try:
                        os.link(
                            temporary,
                            name,
                            src_dir_fd=directory,
                            dst_dir_fd=directory,
                            follow_symlinks=False,
                        )
                    except FileExistsError:
                        raise SecretAlreadyStored(
                            "Credential version already stored"
                        ) from None
                finally:
                    os.unlink(temporary, dir_fd=directory)
                os.fsync(directory)
        except SecretAlreadyStored:
            raise
        except (OSError, NotImplementedError):
            pass
        else:
            return
        raise SecretUnavailable("Encrypted credential could not be stored")

    def _read_record(self, name: str) -> EncryptedSecret:
        limit = _HEADER.size + self._max_secret_bytes + _TAG_SIZE
        try:
            with self._open_directory() as directory:
                handle = os.open(
                    name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
                )
                try:
                    info = os.fstat(handle)
                    if (
                        _is_private(info)
                        and stat.S_ISREG(info.st_mode)
                        and info.st_size <= limit
                    ):
                        with os.fdopen(handle, "rb", closefd=False) as stream:
                            data = stream.read(limit + 1)
                        if _HEADER.size + _TAG_SIZE < len(data) <= limit:
                            magic, format_version, key_version, nonce = (
                                _HEADER.unpack_from(data)
                            )
                            if magic == _MAGIC:
                                return EncryptedSecret(
                                    format_version,
                                    key_version,
                                    nonce,
                                    data[_HEADER.size :],
                                )
                finally:
                    os.close(handle)
        except (OSError, NotImplementedError, ValueError):
            pass
        raise SecretUnavailable("Encrypted credential unavailable")

    @contextmanager
    def _open_directory(self) -> Iterator[int]:
        directory = os.open(
            self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            if not _is_private(os.fstat(directory)):
                raise PermissionError("The credential directory is not private")
            yield directory
        finally:
            os.close(directory)


def _is_private(info: os.stat_result) -> bool:
    return info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0


def _record_name(reference: CredentialReference) -> str:
    return f"{reference.id.hex}.{reference.version}.secret"
