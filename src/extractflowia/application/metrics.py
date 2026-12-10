"""Collect storage and telemetry measurements using fixed metric dimensions."""

from bisect import bisect_left
from dataclasses import dataclass
from math import isfinite

from extractflowia.ports.observability import StorageHealthStatus

from .telemetry import TelemetryBuffer, TelemetryStatus

# Bounds are inclusive seconds. The final bucket has no upper bound.
_STORAGE_PROBE_BOUNDS_SECONDS = (0.005, 0.025, 0.1, 0.5, 1.0, 5.0)


@dataclass(frozen=True, slots=True)
class StorageMetrics:
    ready_probes_total: int
    degraded_probes_total: int
    unavailable_probes_total: int
    probe_duration_bucket_bounds_seconds: tuple[float, ...]
    probe_duration_bucket_counts: tuple[int, ...]
    probe_duration_sum_seconds: float
    checked_out_connections: int | None

    @property
    def mean_probe_duration_seconds(self) -> float | None:
        count = (
            self.ready_probes_total
            + self.degraded_probes_total
            + self.unavailable_probes_total
        )
        return self.probe_duration_sum_seconds / count if count else None


@dataclass(frozen=True, slots=True)
class OperationalMetricsSnapshot:
    storage: StorageMetrics
    telemetry: TelemetryStatus | None


class OperationalMetrics:
    """Keep fixed-size aggregates per runtime event loop."""

    def __init__(self, telemetry: TelemetryBuffer | None = None) -> None:
        self._telemetry = telemetry
        self._probes = dict.fromkeys(StorageHealthStatus, 0)
        self._duration_buckets = [0] * (len(_STORAGE_PROBE_BOUNDS_SECONDS) + 1)
        self._duration_sum = 0.0
        self._checked_out_connections: int | None = None

    def record_storage_probe(
        self,
        status: StorageHealthStatus,
        elapsed_seconds: float,
        checked_out_connections: int | None,
    ) -> None:
        if (
            not isinstance(status, StorageHealthStatus)
            or isinstance(elapsed_seconds, bool)
            or not isfinite(elapsed_seconds)
            or elapsed_seconds < 0
            or (
                checked_out_connections is not None
                and (
                    type(checked_out_connections) is not int
                    or checked_out_connections < 0
                )
            )
        ):
            raise ValueError("Invalid storage probe measurement")
        total = self._duration_sum + elapsed_seconds
        if not isfinite(total):
            raise ValueError("Storage probe duration sum exceeded its numeric range")

        self._probes[status] += 1
        self._duration_buckets[
            bisect_left(_STORAGE_PROBE_BOUNDS_SECONDS, elapsed_seconds)
        ] += 1
        self._duration_sum = total
        self._checked_out_connections = checked_out_connections

    def snapshot(self) -> OperationalMetricsSnapshot:
        return OperationalMetricsSnapshot(
            StorageMetrics(
                ready_probes_total=self._probes[StorageHealthStatus.READY],
                degraded_probes_total=self._probes[StorageHealthStatus.DEGRADED],
                unavailable_probes_total=self._probes[StorageHealthStatus.UNAVAILABLE],
                probe_duration_bucket_bounds_seconds=_STORAGE_PROBE_BOUNDS_SECONDS,
                probe_duration_bucket_counts=tuple(self._duration_buckets),
                probe_duration_sum_seconds=self._duration_sum,
                checked_out_connections=self._checked_out_connections,
            ),
            telemetry=self._telemetry.status if self._telemetry is not None else None,
        )
