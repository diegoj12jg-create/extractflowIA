"""Independent dimensions for extraction availability, progress and acceptance."""

from dataclasses import dataclass
from enum import StrEnum

from .identity import (
    CandidateId,
    ConfidenceResultId,
    ConsensusResultId,
    EntityId,
    EvidenceId,
    ExecutionId,
    ProviderRequestId,
    RawResponseId,
    ResultRevisionId,
    ValidationResultId,
    VariableDefinitionRef,
    VariableResultId,
)
from .temporal import ObservationContext, TemporalMetadata
from .values import CanonicalValue, ValueKind, ValueMetadata


class Availability(StrEnum):
    AVAILABLE = "available"
    UNKNOWN = "unknown"
    NOT_AVAILABLE = "not_available"
    NOT_APPLICABLE = "not_applicable"


class ProcessingStatus(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    NOT_SELECTED = "not_selected"


class ValidationStatus(StrEnum):
    NOT_EVALUATED = "not_evaluated"
    PASSED = "passed"
    FAILED = "failed"


class ConsensusStatus(StrEnum):
    NOT_EVALUATED = "not_evaluated"
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"


class AcceptanceStatus(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    ACCEPTED_WITH_WARNINGS = "accepted_with_warnings"
    REJECTED = "rejected"
    PENDING_REVIEW = "pending_review"
    PENDING_RECOVERY = "pending_recovery"


class RecoveryEligibility(StrEnum):
    NOT_EVALUATED = "not_evaluated"
    ELIGIBLE = "eligible"
    INELIGIBLE = "ineligible"


@dataclass(frozen=True, slots=True)
class ResultStatus:
    availability: Availability
    processing: ProcessingStatus
    validation: ValidationStatus = ValidationStatus.NOT_EVALUATED
    consensus: ConsensusStatus = ConsensusStatus.NOT_EVALUATED
    acceptance: AcceptanceStatus = AcceptanceStatus.PENDING
    recovery: RecoveryEligibility = RecoveryEligibility.NOT_EVALUATED

    def __post_init__(self) -> None:
        if self.acceptance in (
            AcceptanceStatus.ACCEPTED,
            AcceptanceStatus.ACCEPTED_WITH_WARNINGS,
        ) and (
            self.availability is not Availability.AVAILABLE
            or self.processing is not ProcessingStatus.COMPLETED
            or self.validation is ValidationStatus.FAILED
            or self.consensus is ConsensusStatus.UNRESOLVED
        ):
            raise ValueError(
                "An accepted result requires an available, completed outcome"
            )
        if self.processing is ProcessingStatus.NOT_SELECTED and (
            self.availability is Availability.AVAILABLE
            or self.recovery is RecoveryEligibility.ELIGIBLE
        ):
            raise ValueError(
                "An excluded variable cannot have a result or require recovery"
            )


@dataclass(frozen=True, slots=True)
class RawResponse:
    id: RawResponseId
    request_id: ProviderRequestId
    artifact_ref: str
    integrity_digest: str


@dataclass(frozen=True, slots=True)
class ExtractionCandidate:
    id: CandidateId
    entity_id: EntityId
    definition: VariableDefinitionRef
    observation: ObservationContext
    value: CanonicalValue
    raw_response_id: RawResponseId
    evidence_ids: tuple[EvidenceId, ...] = ()
    explanation: str | None = None
    metadata: ValueMetadata = ValueMetadata()
    temporal: TemporalMetadata = TemporalMetadata()


@dataclass(frozen=True, slots=True)
class ConsensusVariableResult:
    id: ConsensusResultId
    candidate_ids: tuple[CandidateId, ...]
    status: ConsensusStatus
    value: CanonicalValue | None = None

    def __post_init__(self) -> None:
        if (self.status is ConsensusStatus.RESOLVED) != (self.value is not None):
            raise ValueError("Only a resolved consensus has a consolidated value")


@dataclass(frozen=True, slots=True)
class VariableResult:
    id: VariableResultId
    entity_id: EntityId
    definition: VariableDefinitionRef
    execution_id: ExecutionId
    observation: ObservationContext
    kind: ValueKind
    status: ResultStatus
    value: CanonicalValue | None = None
    evidence_ids: tuple[EvidenceId, ...] = ()
    consensus_id: ConsensusResultId | None = None
    validation_id: ValidationResultId | None = None
    confidence_id: ConfidenceResultId | None = None
    revision_id: ResultRevisionId | None = None
    explanation: str | None = None
    metadata: ValueMetadata = ValueMetadata()
    temporal: TemporalMetadata = TemporalMetadata()

    def __post_init__(self) -> None:
        if self.status.processing is ProcessingStatus.NOT_SELECTED:
            raise ValueError("A recorded result requires a selected variable")
        if (self.status.availability is Availability.AVAILABLE) != (
            self.value is not None
        ):
            raise ValueError(
                "Result availability must match the presence of a canonical value"
            )
        if self.value is not None and self.value.kind is not self.kind:
            raise ValueError("The recorded value must match the declared variable type")
