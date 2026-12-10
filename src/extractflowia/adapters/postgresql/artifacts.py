"""Store operational artifact registrations and verify scope on every access."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime

from sqlalchemy import RowMapping, insert, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.domain.identity import ProjectId
from extractflowia.domain.temporal import timestamp_utc
from extractflowia.ports.artifacts import (
    ArtifactId,
    ArtifactKind,
    ArtifactRecord,
    ArtifactReference,
)
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)

from .schema import artifact_records


class PostgreSQLArtifactCatalog:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("The artifact catalog requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    async def stage(self, record: ArtifactRecord) -> None:
        if record.reference is not None or record.retired_at is not None:
            raise ValueError("A staged artifact must not already be confirmed")
        async with self._transaction() as database:
            await database.execute(
                insert(artifact_records).values(
                    id=record.id,
                    project_id=record.project_id,
                    kind=record.kind.value,
                    media_type=record.media_type,
                    store_name=record.store_name,
                    created_at=record.created_at,
                )
            )

    async def confirm(
        self, project_id: ProjectId, reference: ArtifactReference
    ) -> bool:
        async with self._transaction() as database:
            updated = await database.scalar(
                update(artifact_records)
                .where(
                    artifact_records.c.id == reference.id,
                    artifact_records.c.project_id == project_id,
                    artifact_records.c.sha256.is_(None),
                    artifact_records.c.retired_at.is_(None),
                )
                .values(size_bytes=reference.size_bytes, sha256=reference.sha256)
                .returning(artifact_records.c.id)
            )
            return updated is not None

    async def find(
        self, project_id: ProjectId, artifact_id: ArtifactId
    ) -> ArtifactRecord | None:
        async with self._transaction() as database:
            result = await database.execute(
                select(artifact_records).where(
                    artifact_records.c.id == artifact_id,
                    artifact_records.c.project_id == project_id,
                )
            )
            row = result.mappings().one_or_none()
            return _record(row, project_id) if row is not None else None

    async def list_pending(
        self, project_id: ProjectId, store_name: str, *, before: datetime, limit: int
    ) -> tuple[ArtifactRecord, ...]:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Pending artifact limit must be between 1 and 1000")
        cutoff = timestamp_utc(before)
        async with self._transaction() as database:
            result = await database.execute(
                select(artifact_records)
                .where(
                    artifact_records.c.project_id == project_id,
                    artifact_records.c.store_name == store_name,
                    artifact_records.c.created_at < cutoff,
                    artifact_records.c.sha256.is_(None),
                    artifact_records.c.retired_at.is_(None),
                )
                .order_by(artifact_records.c.created_at, artifact_records.c.id)
                .limit(limit)
            )
            return tuple(_record(row, project_id) for row in result.mappings())

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncSession]:
        error: Exception
        try:
            async with self._sessions.begin() as database:
                yield database
        except IntegrityError:
            error = PersistenceConstraintViolation(
                "PostgreSQL rejected an artifact record"
            )
        except SQLAlchemyError:
            error = PersistenceUnavailable(
                "PostgreSQL artifact operation could not complete"
            )
        else:
            return
        raise error


def _record(row: RowMapping, project_id: ProjectId) -> ArtifactRecord:
    artifact_id = ArtifactId(row["id"])
    reference = (
        ArtifactReference(artifact_id, row["size_bytes"], row["sha256"])
        if row["sha256"] is not None
        else None
    )
    return ArtifactRecord(
        artifact_id,
        project_id,
        ArtifactKind(row["kind"]),
        row["media_type"],
        row["store_name"],
        row["created_at"],
        reference,
        row["retired_at"],
    )
