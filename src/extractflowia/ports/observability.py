"""Typed technical events independent of authoritative records and storage adapters."""

from dataclasses import dataclass, fields
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.domain.identity import (
    EntityId,
    EntityJobId,
    ExecutionId,
    ProjectId,
    ProviderRequestId,
    TaskAttemptId,
    TaskId,
    VariableId,
)
from extractflowia.domain.temporal import timestamp_utc


class Severity(IntEnum):
    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50


class StorageHealthStatus(StrEnum):
    READY = "ready"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class StorageProbeObserver(Protocol):
    def record_storage_probe(
        self,
        status: StorageHealthStatus,
        elapsed_seconds: float,
        checked_out_connections: int | None,
    ) -> None:
        """Record a completed probe without exporting it synchronously."""
        ...


class Component(StrEnum):
    SECURITY = "security"
    STORAGE = "storage"


class OperationalEventType(StrEnum):
    CREDENTIAL_ACTIVATED = "credential_activated"
    STORAGE_READY = "storage_ready"
    STORAGE_INCOMPATIBLE = "storage_incompatible"
    STORAGE_UNAVAILABLE = "storage_unavailable"


_MESSAGES = {
    OperationalEventType.CREDENTIAL_ACTIVATED: "Credential activation completed.",
    OperationalEventType.STORAGE_READY: "Storage is ready for the requested workload.",
    OperationalEventType.STORAGE_INCOMPATIBLE: "Storage does not satisfy the workload requirements.",
    OperationalEventType.STORAGE_UNAVAILABLE: "Storage availability could not be established.",
}


@dataclass(frozen=True, slots=True)
class OperationContext:
    correlation_id: UUID
    project_id: ProjectId | None = None
    execution_id: ExecutionId | None = None
    entity_id: EntityId | None = None
    entity_job_id: EntityJobId | None = None
    variable_id: VariableId | None = None
    task_id: TaskId | None = None
    attempt_id: TaskAttemptId | None = None
    request_id: ProviderRequestId | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.correlation_id, UUID) or any(
            value is not None and not isinstance(value, UUID)
            for value in (getattr(self, field.name) for field in fields(self))
        ):
            raise ValueError("Operation identifiers must be UUIDs")

    def as_fields(self) -> dict[str, str]:
        identifiers: dict[str, str] = {}
        for field in fields(self):
            value = getattr(self, field.name)
            if value is not None:
                identifiers[field.name] = str(value)
        return identifiers


@dataclass(frozen=True, slots=True)
class OperationalEvent:
    id: UUID
    occurred_at: datetime
    severity: Severity
    type: OperationalEventType
    component: Component
    context: OperationContext
    duration_ms: int | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.id, UUID)
            or not isinstance(self.severity, Severity)
            or not isinstance(self.type, OperationalEventType)
            or not isinstance(self.component, Component)
            or not isinstance(self.context, OperationContext)
        ):
            raise ValueError("Invalid operational event fields")
        if self.duration_ms is not None and (
            type(self.duration_ms) is not int or self.duration_ms < 0
        ):
            raise ValueError("Event duration must be a non-negative integer")
        object.__setattr__(self, "occurred_at", timestamp_utc(self.occurred_at))

    def as_document(self) -> dict[str, str | int]:
        """Serialize stable, controlled fields without free-form diagnostic text."""
        document: dict[str, str | int] = {
            "event_id": str(self.id),
            "timestamp": self.occurred_at.isoformat(),
            "severity": self.severity.name.lower(),
            "event_type": self.type.value,
            "component": self.component.value,
            "message": _MESSAGES[self.type],
            **self.context.as_fields(),
        }
        if self.duration_ms is not None:
            document["duration_ms"] = self.duration_ms
        return document


class OperationalEventPublisher(Protocol):
    def offer(self, event: OperationalEvent) -> bool:
        """Attempt to enqueue an event without blocking."""
        ...


@dataclass(frozen=True, slots=True)
class OperationTelemetry:
    context: OperationContext
    publisher: OperationalEventPublisher

    def record(
        self,
        event_type: OperationalEventType,
        severity: Severity,
        component: Component,
        *,
        duration_ms: int | None = None,
    ) -> None:
        try:
            self.publisher.offer(
                OperationalEvent(
                    uuid4(),
                    datetime.now(UTC),
                    severity,
                    event_type,
                    component,
                    self.context,
                    duration_ms,
                )
            )
        except Exception:
            # A technical event cannot replace or block the operation it describes.
            pass


class OperationalEventDestination(Protocol):
    async def write(self, event: OperationalEvent) -> None:
        """Deliver one optional event. Implementations must honor cancellation."""
        ...
