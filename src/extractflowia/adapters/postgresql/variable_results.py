"""Persist canonical variable results with project-scoped relational identity."""

from sqlalchemy import RowMapping, insert, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, async_sessionmaker

from extractflowia.domain.identity import (
    EntityId,
    ExecutionId,
    ProjectId,
    VariableDefinitionRef,
    VariableId,
    VariableResultId,
)
from extractflowia.domain.results import (
    AcceptanceStatus,
    Availability,
    ConsensusStatus,
    ProcessingStatus,
    RecoveryEligibility,
    ResultStatus,
    ValidationStatus,
    VariableResult,
)
from extractflowia.domain.temporal import (
    ObservationContext,
    ReferencePeriod,
    TemporalMetadata,
)
from extractflowia.domain.values import (
    ValueKind,
    ValueMetadata,
    decode_value,
    encode_value,
)
from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
    VariableResultPage,
)

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import variable_results


class PostgreSQLVariableResultRepository:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Variable result storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLVariableResultRepository":
        repository = cls(bind)
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        variable_results.name,
                        frozenset({TablePrivilege.SELECT, TablePrivilege.INSERT}),
                    ),
                ),
            ),
        )
        return repository

    async def add(self, project_id: ProjectId, result: VariableResult) -> None:
        period = result.observation.reference_period
        try:
            async with self._sessions.begin() as session:
                await session.execute(
                    insert(variable_results).values(
                        id=result.id,
                        project_id=project_id,
                        entity_id=result.entity_id,
                        variable_id=result.definition.variable_id,
                        variable_version=result.definition.version,
                        execution_id=result.execution_id,
                        value_kind=result.kind.value,
                        value=encode_value(result.value),
                        evidence_ids=list(result.evidence_ids),
                        availability=result.status.availability.value,
                        processing=result.status.processing.value,
                        validation=result.status.validation.value,
                        consensus=result.status.consensus.value,
                        acceptance=result.status.acceptance.value,
                        recovery=result.status.recovery.value,
                        consensus_id=result.consensus_id,
                        validation_id=result.validation_id,
                        confidence_id=result.confidence_id,
                        revision_id=result.revision_id,
                        explanation=result.explanation,
                        unit=result.metadata.unit,
                        currency=result.metadata.currency,
                        precision=result.metadata.precision,
                        observation_scope=result.observation.scope,
                        period_start=period.start if period else None,
                        period_end=period.end if period else None,
                        data_cutoff=result.observation.data_cutoff,
                        publication_date=result.temporal.publication_date,
                        availability_date=result.temporal.availability_date,
                        retrieved_at=result.temporal.retrieved_at,
                        extracted_at=result.temporal.extracted_at,
                        validated_at=result.temporal.validated_at,
                        revised_at=result.temporal.revised_at,
                    )
                )
        except IntegrityError:
            error: PersistenceConstraintViolation | PersistenceUnavailable = (
                PersistenceConstraintViolation(
                    "PostgreSQL rejected the variable result"
                )
            )
        except SQLAlchemyError:
            error = PersistenceUnavailable("Variable result could not be stored")
        else:
            return
        raise error from None

    async def get(
        self, project_id: ProjectId, result_id: VariableResultId
    ) -> VariableResult | None:
        try:
            async with self._sessions.begin() as session:
                result = await session.execute(
                    select(variable_results).where(
                        variable_results.c.project_id == project_id,
                        variable_results.c.id == result_id,
                    )
                )
                row = result.mappings().one_or_none()
                return _from_row(row) if row is not None else None
        except (SQLAlchemyError, ValueError, TypeError):
            pass
        raise PersistenceUnavailable("Variable result could not be read") from None

    async def list_for_definition(
        self,
        project_id: ProjectId,
        entity_id: EntityId,
        definition: VariableDefinitionRef,
        *,
        limit: int,
        after: VariableResultId | None = None,
    ) -> VariableResultPage:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Variable result page limit must be between 1 and 1000")
        columns = variable_results.c
        query = select(variable_results).where(
            columns.project_id == project_id,
            columns.entity_id == entity_id,
            columns.variable_id == definition.variable_id,
            columns.variable_version == definition.version,
        )
        if after is not None:
            query = query.where(columns.id > after)
        try:
            async with self._sessions.begin() as session:
                result = await session.execute(
                    query.order_by(columns.id).limit(limit + 1)
                )
                rows = result.mappings().all()
                items = tuple(_from_row(row) for row in rows[:limit])
                cursor = items[-1].id if len(rows) > limit else None
                return VariableResultPage(items, cursor)
        except (SQLAlchemyError, ValueError, TypeError):
            pass
        raise PersistenceUnavailable("Variable results could not be read") from None


def _from_row(row: RowMapping) -> VariableResult:
    period = (
        ReferencePeriod(row["period_start"], row["period_end"])
        if row["period_start"] is not None
        else None
    )
    return VariableResult(
        id=VariableResultId(row["id"]),
        entity_id=EntityId(row["entity_id"]),
        definition=VariableDefinitionRef(
            VariableId(row["variable_id"]), row["variable_version"]
        ),
        execution_id=ExecutionId(row["execution_id"]),
        observation=ObservationContext(
            period, row["observation_scope"], row["data_cutoff"]
        ),
        kind=ValueKind(row["value_kind"]),
        status=ResultStatus(
            availability=Availability(row["availability"]),
            processing=ProcessingStatus(row["processing"]),
            validation=ValidationStatus(row["validation"]),
            consensus=ConsensusStatus(row["consensus"]),
            acceptance=AcceptanceStatus(row["acceptance"]),
            recovery=RecoveryEligibility(row["recovery"]),
        ),
        value=decode_value(row["value"]),
        evidence_ids=tuple(row["evidence_ids"]),
        consensus_id=row["consensus_id"],
        validation_id=row["validation_id"],
        confidence_id=row["confidence_id"],
        revision_id=row["revision_id"],
        explanation=row["explanation"],
        metadata=ValueMetadata(row["unit"], row["currency"], row["precision"]),
        temporal=TemporalMetadata(
            publication_date=row["publication_date"],
            availability_date=row["availability_date"],
            retrieved_at=row["retrieved_at"],
            extracted_at=row["extracted_at"],
            validated_at=row["validated_at"],
            revised_at=row["revised_at"],
        ),
    )
