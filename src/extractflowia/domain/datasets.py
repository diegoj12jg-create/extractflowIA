"""References to immutable dataset versions and result revisions."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from .identity import (
    DatasetId,
    DatasetVersionId,
    ProjectId,
    ResultRevisionId,
    VariableResultId,
)
from .results import VariableResult
from .temporal import timestamp_utc


@dataclass(frozen=True, slots=True)
class Dataset:
    id: DatasetId
    project_id: ProjectId
    name: str


@dataclass(frozen=True, slots=True)
class DatasetVersion:
    id: DatasetVersionId
    dataset_id: DatasetId
    result_ids: tuple[VariableResultId, ...]
    created_at: datetime
    parent_id: DatasetVersionId | None = None
    revision_ids: tuple[ResultRevisionId, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "created_at", timestamp_utc(self.created_at))
        if len(set(self.result_ids)) != len(self.result_ids):
            raise ValueError(
                "A dataset version cannot contain duplicate result references"
            )
        if self.parent_id == self.id:
            raise ValueError("A dataset version cannot be its own parent")


class RevisionOrigin(StrEnum):
    MANUAL = "manual"
    RECOVERY = "recovery"


@dataclass(frozen=True, slots=True)
class ResultRevision:
    id: ResultRevisionId
    original_id: VariableResultId
    replacement_id: VariableResultId
    origin: RevisionOrigin
    reason: str
    actor_ref: str
    revised_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "revised_at", timestamp_utc(self.revised_at))
        if self.original_id == self.replacement_id:
            raise ValueError("A revision requires two distinct result identities")
        if not self.reason.strip() or not self.actor_ref.strip():
            raise ValueError("A revision requires a reason and an actor")

    def validate_continuity(
        self, original: VariableResult, replacement: VariableResult
    ) -> None:
        if (
            original.id != self.original_id
            or replacement.id != self.replacement_id
            or original.entity_id != replacement.entity_id
            or original.definition != replacement.definition
            or original.observation != replacement.observation
        ):
            raise ValueError(
                "The revision must preserve the entity, definition and observation"
            )
