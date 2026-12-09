"""Canonical execution relationships and local consistency checks."""

from dataclasses import dataclass
from datetime import datetime

from .identity import (
    EntityId,
    EntityJobId,
    ExecutionId,
    ProjectId,
    ProviderRequestId,
    SnapshotId,
    TaskAttemptId,
    TaskId,
)
from .temporal import timestamp_utc


@dataclass(frozen=True, slots=True)
class ExecutionRun:
    id: ExecutionId
    project_id: ProjectId
    snapshot_id: SnapshotId
    created_at: datetime
    parent_execution_id: ExecutionId | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "created_at", timestamp_utc(self.created_at))
        if self.parent_execution_id == self.id:
            raise ValueError("An execution cannot be its own parent")


@dataclass(frozen=True, slots=True)
class EntityJob:
    id: EntityJobId
    execution_id: ExecutionId
    entity_id: EntityId


@dataclass(frozen=True, slots=True)
class Task:
    id: TaskId
    execution_id: ExecutionId
    kind: str
    entity_job_id: EntityJobId | None = None
    dependencies: frozenset[TaskId] = frozenset()

    def __post_init__(self) -> None:
        if not self.kind.strip():
            raise ValueError("A task kind is required")
        if self.id in self.dependencies:
            raise ValueError("A task cannot depend on itself")

    def validate_job(self, job: EntityJob) -> None:
        if job.id != self.entity_job_id or job.execution_id != self.execution_id:
            raise ValueError(
                "The entity job does not belong to this task and execution"
            )


@dataclass(frozen=True, slots=True)
class TaskAttempt:
    id: TaskAttemptId
    task_id: TaskId
    number: int
    started_at: datetime
    completed_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.number < 1:
            raise ValueError("A task attempt number starts at one")
        object.__setattr__(self, "started_at", timestamp_utc(self.started_at))
        if self.completed_at is not None:
            completed = timestamp_utc(self.completed_at)
            if completed < self.started_at:
                raise ValueError("A task attempt cannot end before it starts")
            object.__setattr__(self, "completed_at", completed)


@dataclass(frozen=True, slots=True)
class ProviderRequest:
    id: ProviderRequestId
    execution_id: ExecutionId
    task_id: TaskId
    attempt_id: TaskAttemptId
    external_id: str | None = None

    def validate_lineage(self, task: Task, attempt: TaskAttempt) -> None:
        if (
            task.id != self.task_id
            or task.execution_id != self.execution_id
            or attempt.id != self.attempt_id
            or attempt.task_id != task.id
        ):
            raise ValueError(
                "The request, execution, task and attempt do not share a lineage"
            )
