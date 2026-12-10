"""Bounded, integrity-checked artifact storage under a private local root."""

import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from typing import BinaryIO
from uuid import UUID, uuid4

from extractflowia.ports.artifacts import (
    ArtifactAlreadyExists,
    ArtifactId,
    ArtifactIntegrityError,
    ArtifactLimitExceeded,
    ArtifactReference,
    ArtifactUnavailable,
)

_CHUNK_SIZE = 64 * 1024


class LocalArtifactStore:
    """Use immutable UUID-addressed files and make no host path part of the reference."""

    def __init__(self, directory: Path, *, max_bytes: int) -> None:
        if not directory.is_absolute():
            raise ValueError("The artifact directory must be absolute")
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("Artifact storage requires a positive byte limit")
        self._directory = directory
        self._max_bytes = max_bytes

    def store(
        self, source: BinaryIO, *, artifact_id: ArtifactId | None = None
    ) -> ArtifactReference:
        if artifact_id is None:
            artifact_id = ArtifactId(uuid4())
        elif not isinstance(artifact_id, UUID):
            raise ValueError("Artifact identity must be a UUID")
        try:
            with (
                self._open_directory() as directory,
                self._stage(directory) as (name, output),
            ):
                size, digest = _copy_with_digest(source, output, self._max_bytes)
                output.flush()
                os.fsync(output.fileno())
                # Publish only complete content and never replace an existing object.
                _publish_link(directory, name, artifact_id.hex)
                os.fsync(directory)
        except ArtifactAlreadyExists:
            raise
        except OSError:
            error = ArtifactUnavailable("Artifact could not be stored")
        else:
            return ArtifactReference(artifact_id, size, digest)
        raise error

    @contextmanager
    def open_verified(self, reference: ArtifactReference) -> Iterator[BinaryIO]:
        if reference.size_bytes > self._max_bytes:
            raise ArtifactLimitExceeded("Artifact reference exceeds the byte limit")
        with ExitStack() as resources:
            try:
                directory = resources.enter_context(self._open_directory())
                source = resources.enter_context(_open_artifact(directory, reference))
                _, snapshot = resources.enter_context(
                    self._stage(directory, anonymous=True)
                )
                size, digest = _copy_with_digest(source, snapshot, reference.size_bytes)
                if (size, digest) != (reference.size_bytes, reference.sha256):
                    raise ArtifactIntegrityError(
                        "Artifact content does not match its reference"
                    )
                snapshot.seek(0)
            except ArtifactLimitExceeded:
                error = ArtifactIntegrityError(
                    "Artifact content does not match its reference"
                )
            except OSError:
                error = ArtifactIntegrityError("Artifact is missing or unreadable")
            else:
                yield snapshot
                return
            raise error

    def remove_verified(self, reference: ArtifactReference) -> bool:
        """Remove bytes only if the private file still matches the trusted reference."""
        if reference.size_bytes > self._max_bytes:
            raise ArtifactLimitExceeded("Artifact reference exceeds the byte limit")
        try:
            with self._open_directory() as directory:
                try:
                    with _open_artifact(directory, reference) as source:
                        size, digest = _copy_with_digest(
                            source, None, reference.size_bytes
                        )
                        identity = os.fstat(source.fileno())
                except FileNotFoundError:
                    os.fsync(directory)
                    return False
                if (size, digest) != (reference.size_bytes, reference.sha256):
                    raise ArtifactIntegrityError(
                        "Artifact content does not match its reference"
                    )
                current = os.stat(
                    reference.id.hex, dir_fd=directory, follow_symlinks=False
                )
                if (identity.st_dev, identity.st_ino) != (
                    current.st_dev,
                    current.st_ino,
                ):
                    raise ArtifactIntegrityError(
                        "Artifact identity changed during removal"
                    )
                os.unlink(reference.id.hex, dir_fd=directory)
                os.fsync(directory)
                return True
        except ArtifactLimitExceeded:
            error: Exception = ArtifactIntegrityError(
                "Artifact content does not match its reference"
            )
        except OSError:
            error = ArtifactUnavailable("Artifact could not be removed safely")
        raise error

    @contextmanager
    def _open_directory(self) -> Iterator[int]:
        directory = os.open(
            self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            if not _is_private(os.fstat(directory)):
                raise PermissionError("Artifact directory must be private")
            yield directory
        finally:
            os.close(directory)

    @staticmethod
    @contextmanager
    def _stage(
        directory: int, *, anonymous: bool = False
    ) -> Iterator[tuple[str, BinaryIO]]:
        name = f".pending-{token_hex(16)}"
        handle = os.open(
            name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory
        )
        linked = True
        try:
            with os.fdopen(handle, "w+b", closefd=False) as output:
                if anonymous:
                    os.unlink(name, dir_fd=directory)
                    linked = False
                yield name, output
        finally:
            try:
                os.close(handle)
            finally:
                if linked:
                    os.unlink(name, dir_fd=directory)


@contextmanager
def _open_artifact(directory: int, reference: ArtifactReference) -> Iterator[BinaryIO]:
    handle = os.open(
        reference.id.hex, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
    )
    try:
        info = os.fstat(handle)
        if (
            not _is_private(info)
            or not stat.S_ISREG(info.st_mode)
            or info.st_size != reference.size_bytes
        ):
            raise ArtifactIntegrityError("Artifact file does not match its reference")
        with os.fdopen(handle, "rb", closefd=False) as source:
            yield source
    finally:
        os.close(handle)


def _is_private(info: os.stat_result) -> bool:
    return info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0


def _copy_with_digest(
    source: BinaryIO, output: BinaryIO | None, max_bytes: int
) -> tuple[int, str]:
    size = 0
    digest = sha256()
    while chunk := source.read(min(_CHUNK_SIZE, max_bytes - size + 1)):
        size += len(chunk)
        if size > max_bytes:
            raise ArtifactLimitExceeded("Artifact data exceeds the byte limit")
        if output is not None:
            output.write(chunk)
        digest.update(chunk)
    return size, digest.hexdigest()


def _publish_link(directory: int, staged: str, target: str) -> None:
    try:
        os.link(
            staged,
            target,
            src_dir_fd=directory,
            dst_dir_fd=directory,
            follow_symlinks=False,
        )
    except FileExistsError:
        pass
    else:
        return
    raise ArtifactAlreadyExists("Artifact identity already exists")
