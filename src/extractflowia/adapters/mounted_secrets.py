"""Read-only secret delivery from a trusted deployment mount."""

import asyncio
import os
import re
import stat
from collections.abc import Mapping
from contextlib import ExitStack
from pathlib import Path

from extractflowia.security.credentials import SecretLocator
from extractflowia.security.secrets import SecretUnavailable, SecretValue

MOUNTED_PROVIDER = "mounted"
_FILENAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*")
_READ_CHUNK = 16 * 1024


class MountedSecretProvider:
    """Read versioned, regular files directly under a trusted mount directory."""

    def __init__(
        self,
        directory: Path,
        bindings: Mapping[tuple[str, int], str],
        *,
        max_bytes: int = 64 * 1024,
    ) -> None:
        if not directory.is_absolute():
            raise ValueError("The secret mount directory must be absolute")
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("The secret byte limit must be a positive integer")

        self._directory = directory
        self._bindings = dict(bindings)
        self._max_bytes = max_bytes
        names: set[str] = set()
        for (key, version), name in self._bindings.items():
            if not key.strip() or type(version) is not int or version < 1:
                raise ValueError(
                    "Mounted secret bindings require a key and a positive version"
                )
            if not _FILENAME.fullmatch(name) or name in names:
                raise ValueError(
                    "Use a distinct filename inside the mount for each secret version"
                )
            names.add(name)

    async def resolve(self, locator: SecretLocator, version: int) -> SecretValue:
        if locator.provider != MOUNTED_PROVIDER or type(version) is not int:
            raise SecretUnavailable("Mounted credential unavailable")
        name = self._bindings.get((locator.key, version))
        if name is None:
            raise SecretUnavailable("Mounted credential unavailable")
        return await asyncio.to_thread(self._read_secret, name)

    def _read_secret(self, name: str) -> SecretValue:
        try:
            with ExitStack() as descriptors:
                directory = os.open(
                    self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                descriptors.callback(os.close, directory)
                file = os.open(
                    name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=directory,
                )
                descriptors.callback(os.close, file)
                metadata = os.fstat(file)
                if (
                    stat.S_ISREG(metadata.st_mode)
                    and metadata.st_size <= self._max_bytes
                ):
                    data = bytearray()
                    while len(data) <= self._max_bytes:
                        chunk = os.read(
                            file, min(_READ_CHUNK, self._max_bytes + 1 - len(data))
                        )
                        if not chunk:
                            break
                        data.extend(chunk)
                    if 0 < len(data) <= self._max_bytes:
                        return SecretValue(bytes(data))
        except (OSError, NotImplementedError):
            # Filesystem errors may expose internal paths.
            pass
        raise SecretUnavailable("Mounted credential unavailable")
