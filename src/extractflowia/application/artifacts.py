"""Stage, verify and confirm artifact content across independent storage systems."""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from typing import BinaryIO
from uuid import uuid4

from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import (
    ArtifactCatalog,
    ArtifactId,
    ArtifactIntegrityError,
    ArtifactKind,
    ArtifactRecord,
    ArtifactReference,
    ArtifactStore,
    ArtifactUnavailable,
)


class ArtifactRegistration:
    """Record intent before bounded file I/O and publish only verified content."""

    def __init__(
        self,
        catalog: ArtifactCatalog,
        store: ArtifactStore,
        store_name: str,
        *,
        max_concurrent_writes: int,
    ) -> None:
        if type(max_concurrent_writes) is not int or max_concurrent_writes < 1:
            raise ValueError("The artifact worker limit must be a positive integer")
        self._catalog = catalog
        self._store = store
        self._store_name = store_name
        self._slots = asyncio.BoundedSemaphore(max_concurrent_writes)

    async def register(
        self,
        project_id: ProjectId,
        kind: ArtifactKind,
        media_type: str,
        source: BinaryIO,
    ) -> ArtifactRecord:
        """Called by an authorized use case using a project within its scope."""
        record = ArtifactRecord(
            ArtifactId(uuid4()),
            project_id,
            kind,
            media_type,
            self._store_name,
            datetime.now(UTC),
        )
        if self._slots.locked():
            raise ArtifactUnavailable("Artifact write capacity is exhausted")
        await self._slots.acquire()
        try:
            await self._catalog.stage(record)
            writing = asyncio.create_task(
                asyncio.to_thread(self._write_verified, record.id, source)
            )
        except BaseException:
            self._slots.release()
            raise
        writing.add_done_callback(self._complete_write)
        reference = await asyncio.shield(writing)
        if not await self._catalog.confirm(project_id, reference):
            raise ArtifactUnavailable("Artifact registration could not be confirmed")
        return replace(record, reference=reference)

    def _write_verified(
        self, artifact_id: ArtifactId, source: BinaryIO
    ) -> ArtifactReference:
        reference = self._store.store(source, artifact_id=artifact_id)
        if reference.id != artifact_id:
            raise ArtifactIntegrityError(
                "Stored content has an unexpected artifact identity"
            )
        with self._store.open_verified(reference):
            return reference

    def _complete_write(self, writing: asyncio.Task[ArtifactReference]) -> None:
        self._slots.release()
        if not writing.cancelled():
            writing.exception()
