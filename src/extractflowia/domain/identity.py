"""Stable internal references and independently versioned definitions."""

from dataclasses import dataclass
from typing import NewType
from uuid import UUID

ProjectId = NewType("ProjectId", UUID)
EntityId = NewType("EntityId", UUID)
EntityGroupId = NewType("EntityGroupId", UUID)
VariableId = NewType("VariableId", UUID)
ExecutionId = NewType("ExecutionId", UUID)
SnapshotId = NewType("SnapshotId", UUID)
EntityJobId = NewType("EntityJobId", UUID)
TaskId = NewType("TaskId", UUID)
TaskAttemptId = NewType("TaskAttemptId", UUID)
ProviderRequestId = NewType("ProviderRequestId", UUID)
SourceId = NewType("SourceId", UUID)
EvidenceId = NewType("EvidenceId", UUID)
RawResponseId = NewType("RawResponseId", UUID)
CandidateId = NewType("CandidateId", UUID)
ConsensusResultId = NewType("ConsensusResultId", UUID)
ValidationResultId = NewType("ValidationResultId", UUID)
ConfidenceResultId = NewType("ConfidenceResultId", UUID)
VariableResultId = NewType("VariableResultId", UUID)
DatasetId = NewType("DatasetId", UUID)
DatasetVersionId = NewType("DatasetVersionId", UUID)
ResultRevisionId = NewType("ResultRevisionId", UUID)


@dataclass(frozen=True, slots=True)
class VariableDefinitionRef:
    variable_id: VariableId
    version: str

    def __post_init__(self) -> None:
        if not self.version.strip():
            raise ValueError("A variable definition version is required")
