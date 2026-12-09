"""Source and evidence records separate from generated explanations."""

from dataclasses import dataclass
from enum import StrEnum

from .identity import EvidenceId, SourceId
from .temporal import TemporalMetadata


class EvidenceRelation(StrEnum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class SourceReference:
    id: SourceId
    kind: str
    title: str | None = None
    publisher: str | None = None
    locator: str | None = None
    version: str | None = None
    access_restrictions: tuple[str, ...] = ()
    temporal: TemporalMetadata = TemporalMetadata()


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    id: EvidenceId
    source_id: SourceId
    relation: EvidenceRelation
    verification: VerificationStatus = VerificationStatus.UNVERIFIED
    locator: str | None = None
    artifact_ref: str | None = None
    temporal: TemporalMetadata = TemporalMetadata()
