"""Observation time and operational timestamps have separate meanings."""

from dataclasses import dataclass
from datetime import UTC, date, datetime


def timestamp_utc(stamp: datetime) -> datetime:
    if stamp.utcoffset() is None:
        raise ValueError("An operational timestamp must have a timezone")
    return stamp.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class ReferencePeriod:
    """An inclusive calendar interval. Equal endpoints describe a reference date."""

    start: date
    end: date

    def __post_init__(self) -> None:
        if isinstance(self.start, datetime) or isinstance(self.end, datetime):
            raise ValueError("Reference period endpoints must be calendar dates")
        if self.end < self.start:
            raise ValueError("Reference period must end on or after its start")


@dataclass(frozen=True, slots=True)
class ObservationContext:
    reference_period: ReferencePeriod | None = None
    scope: str | None = None
    data_cutoff: datetime | None = None

    def __post_init__(self) -> None:
        if self.data_cutoff is not None:
            object.__setattr__(self, "data_cutoff", timestamp_utc(self.data_cutoff))


@dataclass(frozen=True, slots=True)
class TemporalMetadata:
    publication_date: date | None = None
    availability_date: date | None = None
    retrieved_at: datetime | None = None
    extracted_at: datetime | None = None
    validated_at: datetime | None = None
    revised_at: datetime | None = None

    def __post_init__(self) -> None:
        for day in (self.publication_date, self.availability_date):
            if isinstance(day, datetime):
                raise ValueError("Publication and availability must be calendar dates")
        for name in ("retrieved_at", "extracted_at", "validated_at", "revised_at"):
            stamp = getattr(self, name)
            if stamp is not None:
                object.__setattr__(self, name, timestamp_utc(stamp))
