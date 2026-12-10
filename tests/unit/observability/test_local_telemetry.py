import asyncio
import json
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest

from extractflowia.adapters.json_lines_telemetry import encode_event_line
from extractflowia.adapters.local_telemetry import LocalTelemetryDestination
from extractflowia.application.telemetry import TelemetryBuffer
from extractflowia.ports.observability import (
    Component,
    OperationalEvent,
    OperationalEventType,
    OperationContext,
    Severity,
)


def _event() -> OperationalEvent:
    return OperationalEvent(
        uuid4(),
        datetime(2026, 1, 1, tzinfo=UTC),
        Severity.INFO,
        OperationalEventType.STORAGE_READY,
        Component.STORAGE,
        OperationContext(uuid4()),
    )


def test_local_sink_rotates_and_keeps_only_configured_technical_log_segments(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        directory = tmp_path / "telemetry"
        directory.mkdir(mode=0o700)
        unrelated = directory / "evidence.txt"
        unrelated.write_text("fixture evidence")
        events = [_event() for _ in range(5)]
        segment_bytes = len(encode_event_line(events[0]))
        sink = LocalTelemetryDestination(
            directory, segment_bytes=segment_bytes, archives=2
        )
        buffer = TelemetryBuffer(5)
        assert all(buffer.offer(event) for event in events)
        assert await buffer.drain(sink, max_events=5) == 5

        segments = [directory / f"telemetry.{index:02d}.jsonl" for index in (2, 1)]
        segments.append(directory / "telemetry.jsonl")
        assert sorted(directory.glob("telemetry*.jsonl")) == sorted(segments)
        assert [json.loads(path.read_bytes()) for path in segments] == [
            event.as_document() for event in events[-3:]
        ]
        assert all(path.stat().st_size <= segment_bytes for path in segments)
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in segments)
        assert unrelated.read_text() == "fixture evidence"

    asyncio.run(scenario())


def test_local_sink_refuses_symlinks_and_does_not_rotate_untrusted_files(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        directory = tmp_path / "telemetry"
        directory.mkdir(mode=0o700)
        protected = tmp_path / "fixture.txt"
        protected.write_text("private fixture")
        active = directory / "telemetry.jsonl"
        active.symlink_to(protected)
        event = _event()
        sink = LocalTelemetryDestination(
            directory, segment_bytes=len(encode_event_line(event)), archives=1
        )
        with pytest.raises(OSError):
            await sink.write(event)
        assert protected.read_text() == "private fixture"

        active.unlink()
        await sink.write(event)
        archive = directory / "telemetry.01.jsonl"
        archive.symlink_to(protected)
        with pytest.raises(PermissionError):
            await sink.write(_event())
        assert archive.is_symlink()
        assert active.read_bytes() == encode_event_line(event)
        assert protected.read_text() == "private fixture"

    asyncio.run(scenario())


def test_local_sink_rotates_by_segment_age_after_reopening(tmp_path: Path) -> None:
    async def scenario() -> None:
        directory = tmp_path / "telemetry"
        directory.mkdir(mode=0o700)
        events = [_event() for _ in range(3)]
        original = LocalTelemetryDestination(
            directory, segment_bytes=4096, archives=2, segment_age=timedelta(seconds=60)
        )
        started_ns = 1_800_000_000_000_000_000
        with patch(
            "extractflowia.adapters.local_telemetry.time_ns", return_value=started_ns
        ):
            await original.write(events[0])
        with patch(
            "extractflowia.adapters.local_telemetry.time_ns",
            return_value=started_ns + 59_000_000_000,
        ):
            await original.write(events[1])
        lock = directory / ".telemetry.lock"
        assert lock.stat().st_mtime_ns == started_ns

        reopened = LocalTelemetryDestination(
            directory, segment_bytes=4096, archives=2, segment_age=timedelta(seconds=60)
        )
        with patch(
            "extractflowia.adapters.local_telemetry.time_ns",
            return_value=started_ns + 60_000_000_000,
        ):
            await reopened.write(events[2])
        assert (directory / "telemetry.01.jsonl").read_bytes() == b"".join(
            encode_event_line(event) for event in events[:2]
        )
        assert (directory / "telemetry.jsonl").read_bytes() == encode_event_line(
            events[2]
        )
        assert lock.stat().st_mtime_ns == started_ns + 60_000_000_000

    asyncio.run(scenario())
