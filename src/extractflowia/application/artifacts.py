"""Stage, verify and confirm artifact content across independent storage systems."""

import asyncio
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from threading import Event
from typing import BinaryIO
from uuid import UUID, uuid4

from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import (
    ArtifactCatalog,
    ArtifactCursor,
    ArtifactId,
    ArtifactIntegrityError,
    ArtifactInventoryPage,
    ArtifactKind,
    ArtifactRecord,
    ArtifactReference,
    ArtifactStore,
    ArtifactUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
    SecurityAuditStore,
)
from extractflowia.security.authorization import (
    AccessScope,
    AuthorizationDenied,
    AuthorizationService,
    Permission,
    Principal,
    ScopeKind,
)

REGISTER_ARTIFACT = Permission("artifact", "register")
INSPECT_ARTIFACT = Permission("artifact", "inspect")
READ_ARTIFACT = Permission("artifact", "read")
_READ_CHUNK_SIZE = 64 * 1024
LIST_PENDING_ARTIFACTS = Permission("artifact", "list_pending")
LIST_ARTIFACT_INVENTORY = Permission("artifact", "list_inventory")
RECONCILE_ARTIFACT = Permission("artifact", "reconcile")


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
        if (
            record is None
            or record.store_name != self._store_name
            or record.retired_at is not None
        ):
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
            and current.retired_at is None
        ):
            return current
        raise ArtifactUnavailable("Artifact registration could not be confirmed")

    async def find(
        self, project_id: ProjectId, artifact_id: ArtifactId
    ) -> ArtifactRecord | None:
        record = await self._catalog.find(project_id, artifact_id)
        return (
            record
            if record is not None and record.store_name == self._store_name
            else None
        )

    async def read(
        self, project_id: ProjectId, artifact_id: ArtifactId, destination: BinaryIO
    ) -> ArtifactReference:
        record = await self.find(project_id, artifact_id)
        if record is None or record.reference is None or record.retired_at is not None:
            raise ArtifactUnavailable("Confirmed artifact content is unavailable")
        await self._take_slot()
        cancelled = Event()
        try:
            return await self._run_file_work(
                partial(self._copy_content, record.reference, destination, cancelled)
            )
        except asyncio.CancelledError:
            cancelled.set()
            raise

    def _copy_content(
        self, reference: ArtifactReference, destination: BinaryIO, cancelled: Event
    ) -> ArtifactReference:
        with self._store.open_verified(reference) as source:
            try:
                while chunk := source.read(_READ_CHUNK_SIZE):
                    remaining = memoryview(chunk)
                    while remaining:
                        if cancelled.is_set():
                            raise ArtifactUnavailable("Artifact delivery was cancelled")
                        written = destination.write(remaining)
                        if type(written) is not int or not 0 < written <= len(
                            remaining
                        ):
                            raise OSError(
                                "Artifact destination did not accept its bytes"
                            )
                        remaining = remaining[written:]
            except OSError:
                pass
            else:
                return reference
        raise ArtifactUnavailable("Artifact content could not be delivered")

    async def list_pending(
        self, project_id: ProjectId, *, before: datetime, limit: int
    ) -> tuple[ArtifactRecord, ...]:
        return await self._catalog.list_pending(
            project_id, self._store_name, before=before, limit=limit
        )

    async def inventory(
        self, project_id: ProjectId, *, limit: int, after: ArtifactCursor | None = None
    ) -> ArtifactInventoryPage:
        return await self._catalog.inventory(
            project_id, self._store_name, limit=limit, after=after
        )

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


class ArtifactOperations:
    """Apply project-scoped permissions and audit decisions before using artifact storage."""

    def __init__(
        self,
        authorization: AuthorizationService,
        registration: ArtifactRegistration,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._registration = registration
        self._audit = audit

    async def register(
        self,
        actor: Principal,
        project_id: ProjectId,
        kind: ArtifactKind,
        media_type: str,
        source: BinaryIO,
        *,
        correlation_id: UUID,
    ) -> ArtifactRecord:
        await self._require(
            actor,
            project_id,
            REGISTER_ARTIFACT,
            SecurityAction.REGISTER_ARTIFACT,
            correlation_id,
            project_id,
        )
        return await self._registration.register(project_id, kind, media_type, source)

    async def inspect(
        self,
        actor: Principal,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        *,
        correlation_id: UUID,
    ) -> ArtifactRecord | None:
        await self._require(
            actor,
            project_id,
            INSPECT_ARTIFACT,
            SecurityAction.INSPECT_ARTIFACT,
            correlation_id,
            artifact_id,
        )
        return await self._registration.find(project_id, artifact_id)

    async def read(
        self,
        actor: Principal,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        destination: BinaryIO,
        *,
        correlation_id: UUID,
    ) -> ArtifactReference:
        """Write verified content into a response stream owned by the authorized caller."""
        await self._require(
            actor,
            project_id,
            READ_ARTIFACT,
            SecurityAction.READ_ARTIFACT,
            correlation_id,
            artifact_id,
        )
        return await self._registration.read(project_id, artifact_id, destination)

    async def list_pending(
        self,
        actor: Principal,
        project_id: ProjectId,
        *,
        before: datetime,
        limit: int,
        correlation_id: UUID,
    ) -> tuple[ArtifactRecord, ...]:
        await self._require(
            actor,
            project_id,
            LIST_PENDING_ARTIFACTS,
            SecurityAction.LIST_PENDING_ARTIFACTS,
            correlation_id,
            project_id,
        )
        return await self._registration.list_pending(
            project_id, before=before, limit=limit
        )

    async def inventory(
        self,
        actor: Principal,
        project_id: ProjectId,
        *,
        limit: int,
        correlation_id: UUID,
        after: ArtifactCursor | None = None,
    ) -> ArtifactInventoryPage:
        await self._require(
            actor,
            project_id,
            LIST_ARTIFACT_INVENTORY,
            SecurityAction.LIST_ARTIFACT_INVENTORY,
            correlation_id,
            project_id,
        )
        return await self._registration.inventory(project_id, limit=limit, after=after)

    async def reconcile(
        self,
        actor: Principal,
        project_id: ProjectId,
        expected: ArtifactReference,
        *,
        correlation_id: UUID,
    ) -> ArtifactRecord:
        """Reconcile using an expected reference provided by a trusted internal workflow."""
        await self._require(
            actor,
            project_id,
            RECONCILE_ARTIFACT,
            SecurityAction.RECONCILE_ARTIFACT,
            correlation_id,
            expected.id,
        )
        return await self._registration.reconcile(project_id, expected)

    async def _require(
        self,
        actor: Principal,
        project_id: ProjectId,
        permission: Permission,
        action: SecurityAction,
        correlation_id: UUID,
        resource_id: UUID,
    ) -> None:
        try:
            await self._authorization.require(
                actor, permission, AccessScope(ScopeKind.PROJECT, project_id)
            )
        except AuthorizationDenied:
            approved = False
        else:
            approved = True

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    action,
                    AuditOutcome.APPROVED if approved else AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    resource_id,
                )
            )
        except Exception:
            audit_available = False
        else:
            audit_available = True
        if not approved:
            raise AuthorizationDenied("Operation not authorized")
        if not audit_available:
            raise ArtifactUnavailable("Artifact operation could not be audited")
