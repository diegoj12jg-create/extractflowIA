import asyncio
import json
from io import BytesIO
from pathlib import Path
from uuid import uuid4

import pytest

from extractflowia.ports.observability import (
    Component,
    OperationalEventType,
    OperationContext,
    OperationTelemetry,
    Severity,
)
from extractflowia.telemetry_runtime import (
    InvalidTelemetrySettings,
    TelemetrySettings,
    open_local_telemetry,
    read_telemetry_settings,
)


def test_imported_settings_control_optional_delivery_to_trusted_local_directory(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        directory = tmp_path / "technical"
        directory.mkdir(mode=0o700)
        settings = read_telemetry_settings(
            BytesIO(
                b'{"version":1,"minimum_severity":"WARNING","capacity":2,"segment_age_seconds":10}'
            )
        )
        assert settings == TelemetrySettings(
            minimum_severity=Severity.WARNING, capacity=2, segment_age_seconds=10
        )
        correlation = OperationContext(uuid4())
        async with open_local_telemetry(directory, settings) as buffer:
            telemetry = OperationTelemetry(correlation, buffer)
            telemetry.record(
                OperationalEventType.STORAGE_READY, Severity.INFO, Component.STORAGE
            )
            telemetry.record(
                OperationalEventType.STORAGE_UNAVAILABLE,
                Severity.ERROR,
                Component.STORAGE,
            )
        records = (directory / "telemetry.jsonl").read_bytes().splitlines()
        assert len(records) == 1
        document = json.loads(records[0])
        assert document["correlation_id"] == str(correlation.correlation_id)
        assert document["event_type"] == OperationalEventType.STORAGE_UNAVAILABLE.value

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "document",
    [
        b'{"version":2}',
        b'{"version":true}',
        b'{"version":1,"path":"/fixture-private-path"}',
        b'{"version":1,"minimum_severity":"fixture-private-value"}',
        b'{"version":1,"capacity":true}',
        b'{"version":1,"interval_ms":0}',
        b'{"version":1,"archives":33}',
        b'{"version":1,"segment_age_seconds":-1}',
        b'{"version":1,"capacity":1,"capacity":2}',
    ],
)
def test_rejects_invalid_or_privileged_settings_without_echoing_input(
    document: bytes,
) -> None:
    with pytest.raises(InvalidTelemetrySettings) as error:
        read_telemetry_settings(BytesIO(document))
    assert "fixture-private" not in str(error.value)
