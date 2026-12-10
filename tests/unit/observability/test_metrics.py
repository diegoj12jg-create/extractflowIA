from datetime import UTC, datetime
from uuid import uuid4

import pytest

from extractflowia.application.metrics import OperationalMetrics
from extractflowia.application.telemetry import TelemetryBuffer, TelemetryStatus
from extractflowia.ports.observability import (
    Component,
    OperationalEvent,
    OperationalEventType,
    OperationContext,
    Severity,
    StorageHealthStatus,
)


def test_probe_metrics_aggregate_fixed_buckets_and_read_telemetry_status() -> None:
    buffer = TelemetryBuffer(1)
    metrics = OperationalMetrics(buffer)
    empty = metrics.snapshot()
    assert empty.storage.checked_out_connections is None
    assert empty.storage.mean_probe_duration_seconds is None
    assert empty.telemetry == TelemetryStatus(0, 0, 0)

    metrics.record_storage_probe(StorageHealthStatus.READY, 0.005, 1)
    metrics.record_storage_probe(StorageHealthStatus.DEGRADED, 0.026, 2)
    metrics.record_storage_probe(StorageHealthStatus.UNAVAILABLE, 6.0, None)

    event = OperationalEvent(
        uuid4(),
        datetime.now(UTC),
        Severity.INFO,
        OperationalEventType.STORAGE_READY,
        Component.STORAGE,
        OperationContext(uuid4()),
    )
    assert buffer.offer(event)
    assert not buffer.offer(event)
    measured = metrics.snapshot()
    assert measured.storage.ready_probes_total == 1
    assert measured.storage.degraded_probes_total == 1
    assert measured.storage.unavailable_probes_total == 1
    assert measured.storage.probe_duration_bucket_counts == (1, 0, 1, 0, 0, 0, 1)
    assert measured.storage.mean_probe_duration_seconds == pytest.approx(6.031 / 3)
    assert measured.storage.checked_out_connections is None
    assert measured.telemetry == TelemetryStatus(1, 1, 0)
    assert empty.storage.ready_probes_total == 0


def test_invalid_probe_values_leave_all_aggregates_unchanged() -> None:
    metrics = OperationalMetrics()
    before = metrics.snapshot()
    for elapsed, checked_out in ((float("nan"), 1), (-0.01, 1), (0.01, -1)):
        with pytest.raises(ValueError, match="Invalid storage probe"):
            metrics.record_storage_probe(
                StorageHealthStatus.READY, elapsed, checked_out
            )
    assert metrics.snapshot() == before
