"""Stage, verify and confirm artifact content across independent storage systems."""

import asyncio
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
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
        await self._take_slot()
        try:
            await self._catalog.stage(record)
        except BaseException:
            self._slots.release()
            raise
        reference = await self._run_file_work(
            partial(self._write_verified, record.id, source)
        )
        if not await self._catalog.confirm(project_id, reference):
            raise ArtifactUnavailable("Artifact registration could not be confirmed")
        return replace(record, reference=reference)

    async def reconcile(
        self, project_id: ProjectId, expected: ArtifactReference
    ) -> ArtifactRecord:
        """Confirm interrupted content against a reference from an authorized, trusted source."""
        record = await self._catalog.find(project_id, expected.id)
        if record is None or record.store_name != self._store_name:
            raise ArtifactUnavailable("Artifact registration is unavailable")
        if record.reference is not None and record.reference != expected:
            raise ArtifactIntegrityError(
                "Artifact reference does not match its registration"
            )

        await self._take_slot()
        await self._run_file_work(partial(self._verify, expected))
        if record.reference is not None:
            return record
        if await self._catalog.confirm(project_id, expected):
            return replace(record, reference=expected)

        current = await self._catalog.find(project_id, expected.id)
        if (
            current is not None
            and current.store_name == self._store_name
            and current.reference == expected
        ):
            return current
        raise ArtifactUnavailable("Artifact registration could not be confirmed")

    async def _take_slot(self) -> None:
        if self._slots.locked():
            raise ArtifactUnavailable("Artifact I/O capacity is exhausted")
        await self._slots.acquire()

    async def _run_file_work(
        self, operation: Callable[[], ArtifactReference]
    ) -> ArtifactReference:
        try:
            work = asyncio.create_task(asyncio.to_thread(operation))
        except BaseException:
            self._slots.release()
            raise
        work.add_done_callback(self._complete_work)
        return await asyncio.shield(work)

    def _write_verified(
        self, artifact_id: ArtifactId, source: BinaryIO
    ) -> ArtifactReference:
        reference = self._store.store(source, artifact_id=artifact_id)
        if reference.id != artifact_id:
            raise ArtifactIntegrityError(
                "Stored content has an unexpected artifact identity"
            )
        return self._verify(reference)

    def _verify(self, reference: ArtifactReference) -> ArtifactReference:
        with self._store.open_verified(reference):
            return reference

    def _complete_work(self, work: asyncio.Task[ArtifactReference]) -> None:
        self._slots.release()
        if not work.cancelled():
            work.exception()
