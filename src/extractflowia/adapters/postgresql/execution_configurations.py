"""Persist verified execution configuration without dispatching work."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import insert, select
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, async_sessionmaker

from extractflowia.application.execution_preflight import PreparedExtraction
from extractflowia.domain.identity import SnapshotId
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authorization import Principal

from .schema import execution_configuration_entities, execution_configurations
from .security import security_audit_insert


class PostgreSQLExecutionConfigurations:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Execution configuration storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    async def capture(
        self,
        snapshot_id: SnapshotId,
        prepared: PreparedExtraction,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        """Save once and reject any replay that would change the initial configuration."""
        if (
            not prepared.entity_ids
            or tuple(sorted(set(prepared.entity_ids))) != prepared.entity_ids
        ):
            raise ValueError(
                "Prepared configuration requires ordered, distinct entities"
            )
        project_id = prepared.project_id
        limits = [
            {
                "field": limit.field.value,
                "value": limit.value,
                "source": limit.source.name.lower()
                if limit.source is not None
                else None,
                "maximum": limit.maximum,
                "enforced_by": [authority.value for authority in limit.enforced_by],
            }
            for limit in prepared.limits
        ]
        columns = execution_configurations.c
        scope = (columns.project_id == project_id, columns.id == snapshot_id)
        members = execution_configuration_entities.c
        try:
            async with self._sessions.begin() as session:
                created = await session.scalar(
                    postgres_insert(execution_configurations)
                    .values(
                        project_id=project_id,
                        id=snapshot_id,
                        schema_integrity_id=prepared.schema.integrity_id,
                        profile_id=prepared.profile_id,
                        profile_version=prepared.profile_version,
                        limits=limits,
                    )
                    .on_conflict_do_nothing(
                        index_elements=[columns.project_id, columns.id]
                    )
                    .returning(columns.id)
                )
                if created is None:
                    result = await session.execute(
                        select(execution_configurations).where(*scope)
                    )
                    current = result.mappings().one()
                    rows = await session.execute(
                        select(members.entity_id)
                        .where(
                            members.project_id == project_id,
                            members.configuration_id == snapshot_id,
                        )
                        .order_by(members.entity_id)
                    )
                    if (
                        current["schema_integrity_id"] == prepared.schema.integrity_id
                        and current["profile_id"] == prepared.profile_id
                        and current["profile_version"] == prepared.profile_version
                        and current["limits"] == limits
                        and tuple(rows.scalars()) == prepared.entity_ids
                    ):
                        return False
                    raise PersistenceConstraintViolation(
                        "Execution configuration already exists with different data"
                    )
                await session.execute(
                    insert(execution_configuration_entities),
                    [
                        {
                            "project_id": project_id,
                            "configuration_id": snapshot_id,
                            "entity_id": entity_id,
                        }
                        for entity_id in prepared.entity_ids
                    ],
                )
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.CAPTURE_EXTRACTION_CONFIGURATION,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            snapshot_id,
                        )
                    )
                )
                return True
        except IntegrityError:
            raise PersistenceUnavailable(
                "Execution configuration integrity could not be established"
            ) from None
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Execution configuration could not be captured"
            ) from None
