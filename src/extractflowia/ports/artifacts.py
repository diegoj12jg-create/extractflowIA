"""Portable references and the synchronous artifact storage contract."""

import re
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import BinaryIO, NewType, Protocol
from uuid import UUID

from extractflowia.domain.identity import ProjectId
from extractflowia.domain.temporal import timestamp_utc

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


class ArtifactAlreadyExists(ArtifactUnavailable):
    """The store will not replace an existing artifact identity."""


class ArtifactIntegrityError(ValueError):
    """The stored artifact is missing or differs from its trusted reference."""


class ArtifactRetained(PermissionError):
    """A protected artifact is still required by an active retention hold."""


class ArtifactHoldKind(StrEnum):
    EXECUTION = "execution"
    HISTORY = "history"
    RECOVERY = "recovery"


class ArtifactLimitExceeded(ValueError):
    """The artifact exceeds the configured storage limit."""


class ArtifactStore(Protocol):
    """Stream artifacts. Asynchronous callers must use bounded I/O workers."""

    def store(
        self, source: BinaryIO, *, artifact_id: ArtifactId | None = None
    ) -> ArtifactReference: ...

    def open_verified(
        self, reference: ArtifactReference
    ) -> AbstractContextManager[BinaryIO]:
        """Expose a readable snapshot only after its size and digest are verified."""
        ...


class ArtifactKind(StrEnum):
    SOURCE_DOCUMENT = "source_document"
    RETRIEVED_INFORMATION = "retrieved_information"
    PROMPT = "prompt"
    PROVIDER_RESPONSE = "provider_response"
    INTERMEDIATE = "intermediate"
    EVIDENCE = "evidence"
    DATASET_EXPORT = "dataset_export"
    REPORT = "report"
    EXECUTION_LOG_ARCHIVE = "execution_log_archive"
    MIGRATION_MANIFEST = "migration_manifest"


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    """A persisted registration with an optional, verified content reference."""

    id: ArtifactId
    project_id: ProjectId
    kind: ArtifactKind
    media_type: str
    store_name: str
    created_at: datetime
    reference: ArtifactReference | None = None
    retired_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not isinstance(self.project_id, UUID):
            raise ValueError("Artifact and project identities must be UUIDs")
        if (
            not isinstance(self.kind, ArtifactKind)
            or not self.media_type.strip()
            or not self.store_name.strip()
        ):
            raise ValueError(
                "An artifact requires a kind, media type and storage identifier"
            )
        if self.reference is not None and self.reference.id != self.id:
            raise ValueError(
                "The artifact reference must identify the registered artifact"
            )
        object.__setattr__(self, "created_at", timestamp_utc(self.created_at))
        if self.retired_at is not None:
            retired_at = timestamp_utc(self.retired_at)
            if self.reference is None or retired_at < self.created_at:
                raise ValueError(
                    "Only a confirmed artifact can be retired after registration"
                )
            object.__setattr__(self, "retired_at", retired_at)


class ArtifactInventoryState(StrEnum):
    PENDING = "pending"
    AVAILABLE = "available"
    RETIRED = "retired"
    PURGE_PENDING = "purge_pending"
    PURGED = "purged"


@dataclass(frozen=True, slots=True)
class ArtifactCursor:
    created_at: datetime
    id: ArtifactId

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID):
            raise ValueError("Artifact cursor identity must be a UUID")
        object.__setattr__(self, "created_at", timestamp_utc(self.created_at))


@dataclass(frozen=True, slots=True)
class ArtifactInventoryItem:
    record: ArtifactRecord
    state: ArtifactInventoryState


@dataclass(frozen=True, slots=True)
class ArtifactInventoryPage:
    items: tuple[ArtifactInventoryItem, ...]
    next_cursor: ArtifactCursor | None


class ArtifactCatalog(Protocol):
    async def stage(self, record: ArtifactRecord) -> None:
        """Persist a registration before writing its content."""
        ...

    async def confirm(
        self, project_id: ProjectId, reference: ArtifactReference
    ) -> bool:
        """Publish the verified reference only if its registration is still pending."""
        ...

    async def find(
        self, project_id: ProjectId, artifact_id: ArtifactId
    ) -> ArtifactRecord | None: ...

    async def list_pending(
        self, project_id: ProjectId, store_name: str, *, before: datetime, limit: int
    ) -> tuple[ArtifactRecord, ...]:
        """Return a bounded prefix of unresolved registrations in stable chronological order."""
        ...

    async def inventory(
        self,
        project_id: ProjectId,
        store_name: str,
        *,
        limit: int,
        after: ArtifactCursor | None = None,
    ) -> ArtifactInventoryPage:
        """List a bounded, stable page for one project and store."""
        ...


class ArtifactPurgeStore(Protocol):
    def remove_verified(self, reference: ArtifactReference) -> bool:
        """Remove only matching content. Return false if the content is already absent."""
        ...
