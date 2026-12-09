from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from uuid import uuid4

import pytest

from extractflowia.domain.datasets import ResultRevision, RevisionOrigin
from extractflowia.domain.execution import EntityJob, ProviderRequest, Task, TaskAttempt
from extractflowia.domain.identity import (
    EntityId,
    EntityJobId,
    ExecutionId,
    ProviderRequestId,
    ResultRevisionId,
    TaskAttemptId,
    TaskId,
    VariableDefinitionRef,
    VariableId,
    VariableResultId,
)
from extractflowia.domain.results import (
    AcceptanceStatus,
    Availability,
    ProcessingStatus,
    RecoveryEligibility,
    ResultStatus,
    VariableResult,
)
from extractflowia.domain.temporal import ObservationContext, ReferencePeriod
from extractflowia.domain.values import CanonicalValue, ValueKind

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_request_lineage_matches_task_attempt_and_execution() -> None:
    execution_id = ExecutionId(uuid4())
    job = EntityJob(EntityJobId(uuid4()), execution_id, EntityId(uuid4()))
    task = Task(TaskId(uuid4()), execution_id, "extraction", job.id)
    attempt = TaskAttempt(TaskAttemptId(uuid4()), task.id, 1, NOW)
    request = ProviderRequest(
        ProviderRequestId(uuid4()), execution_id, task.id, attempt.id
    )
    task.validate_job(job)
    request.validate_lineage(task, attempt)

    with pytest.raises(ValueError, match="entity job"):
        task.validate_job(replace(job, execution_id=ExecutionId(uuid4())))
    with pytest.raises(ValueError, match="share a lineage"):
        request.validate_lineage(task, replace(attempt, task_id=TaskId(uuid4())))
    with pytest.raises(ValueError, match="end before"):
        replace(attempt, completed_at=NOW - timedelta(seconds=1))


def test_missing_results_remain_identifiable_and_zero_is_a_value() -> None:
    outcome = VariableResult(
        VariableResultId(uuid4()),
        EntityId(uuid4()),
        VariableDefinitionRef(VariableId(uuid4()), "1"),
        ExecutionId(uuid4()),
        ObservationContext(),
        ValueKind.INTEGER,
        ResultStatus(Availability.UNKNOWN, ProcessingStatus.FAILED),
    )
    assert outcome.value is None
    with pytest.raises(ValueError, match="availability"):
        replace(outcome, value=CanonicalValue(ValueKind.INTEGER, 0))
    with pytest.raises(ValueError, match="excluded"):
        ResultStatus(
            Availability.UNKNOWN,
            ProcessingStatus.NOT_SELECTED,
            recovery=RecoveryEligibility.ELIGIBLE,
        )

    status = ResultStatus(
        Availability.AVAILABLE,
        ProcessingStatus.COMPLETED,
        acceptance=AcceptanceStatus.ACCEPTED,
    )
    accepted = replace(
        outcome, status=status, value=CanonicalValue(ValueKind.INTEGER, 0)
    )
    assert accepted.value == CanonicalValue(ValueKind.INTEGER, 0)
    with pytest.raises(ValueError, match="declared variable type"):
        replace(accepted, value=CanonicalValue(ValueKind.BOOLEAN, False))


def test_revision_cannot_replace_a_historical_observation_with_a_different_period() -> (
    None
):
    original = VariableResult(
        VariableResultId(uuid4()),
        EntityId(uuid4()),
        VariableDefinitionRef(VariableId(uuid4()), "1"),
        ExecutionId(uuid4()),
        ObservationContext(ReferencePeriod(date(2023, 1, 1), date(2023, 12, 31))),
        ValueKind.INTEGER,
        ResultStatus(Availability.UNKNOWN, ProcessingStatus.FAILED),
    )
    recovered = replace(
        original, id=VariableResultId(uuid4()), execution_id=ExecutionId(uuid4())
    )
    revision = ResultRevision(
        ResultRevisionId(uuid4()),
        original.id,
        recovered.id,
        RevisionOrigin.RECOVERY,
        "Retry using additional historical evidence",
        "recovery-service",
        NOW,
    )
    revision.validate_continuity(original, recovered)
    with pytest.raises(
        ValueError, match="preserve the entity, definition and observation"
    ):
        revision.validate_continuity(
            original, replace(recovered, observation=ObservationContext())
        )
