"""Portable references and the synchronous artifact storage contract."""

import re
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import BinaryIO, NewType, Protocol
from uuid import UUID

ArtifactId = NewType("ArtifactId", UUID)
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class ArtifactReference:
    id: ArtifactId
    size_bytes: int
    sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID):
            raise ValueError("Artifact identity must be a UUID")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise ValueError("Artifact size must be a non-negative integer")
        if not _SHA256.fullmatch(self.sha256):
            raise ValueError("Artifact digest must be lowercase SHA-256 hexadecimal")


class ArtifactUnavailable(RuntimeError):
    """The artifact store cannot complete the requested operation."""


class ArtifactIntegrityError(ValueError):
    """The stored artifact is missing or differs from its trusted reference."""


class ArtifactLimitExceeded(ValueError):
    """The artifact exceeds the configured storage limit."""


class ArtifactStore(Protocol):
    """Stream artifacts. Asynchronous callers must use bounded I/O workers."""

    def store(self, source: BinaryIO) -> ArtifactReference: ...

    def open_verified(
        self, reference: ArtifactReference
    ) -> AbstractContextManager[BinaryIO]:
        """Expose a readable snapshot only after its size and digest are verified."""
        ...
