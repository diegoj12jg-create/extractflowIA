import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from extractflowia.adapters.json_lines_telemetry import JsonLinesTelemetryDestination
from extractflowia.application.telemetry import TelemetryBuffer, TelemetryStatus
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
        datetime.now(UTC),
        Severity.INFO,
        OperationalEventType.STORAGE_READY,
        Component.STORAGE,
        OperationContext(uuid4()),
    )


def test_telemetry_filters_and_drops_overflow_without_blocking() -> None:
    class Destination:
        def __init__(self) -> None:
            self.events: list[OperationalEvent] = []

        async def write(self, event: OperationalEvent) -> None:
            self.events.append(event)

    async def scenario() -> None:
        buffer = TelemetryBuffer(2)
        first, second, overflow = _event(), _event(), _event()
        assert not buffer.offer(replace(first, severity=Severity.DEBUG))
        assert not buffer.status.degraded
        assert buffer.offer(first)
        assert buffer.offer(second)
        assert not buffer.offer(overflow)
        assert buffer.status == TelemetryStatus(2, 1, 0)
        destination = Destination()
        assert await buffer.drain(destination, max_events=1) == 1
        assert buffer.status.pending == 1
        assert await buffer.drain(destination, max_events=2) == 1
        assert destination.events == [first, second]

    asyncio.run(scenario())


def test_telemetry_counts_failed_deliveries_and_continues_within_batch() -> None:
    async def scenario() -> None:
        first, second, third = _event(), _event(), _event()
        buffer = TelemetryBuffer(3, delivery_timeout=0.01)
        for event in (first, second, third):
            assert buffer.offer(event)

        class Destination:
            async def write(self, event: OperationalEvent) -> None:
                if event == first:
                    raise OSError("fixture destination unavailable")
                if event == second:
                    await asyncio.Event().wait()

        assert (
            await asyncio.wait_for(buffer.drain(Destination(), max_events=3), timeout=1)
            == 1
        )
        assert buffer.status == TelemetryStatus(0, 0, 2)
        assert buffer.status.degraded

    asyncio.run(scenario())


def test_cancelling_delivery_releases_buffer_for_next_drain() -> None:
    async def scenario() -> None:
        buffer = TelemetryBuffer(2)
        first, second = _event(), _event()
        assert buffer.offer(first)
        assert buffer.offer(second)
        started = asyncio.Event()
        received: list[OperationalEvent] = []

        class Destination:
            async def write(self, event: OperationalEvent) -> None:
                if event == first:
                    started.set()
                    await asyncio.Event().wait()
                received.append(event)

        destination = Destination()
        delivery = asyncio.create_task(buffer.drain(destination, max_events=2))
        await asyncio.wait_for(started.wait(), timeout=1)
        assert await buffer.drain(destination, max_events=1) == 0
        delivery.cancel()
        with pytest.raises(asyncio.CancelledError):
            await delivery
        assert await buffer.drain(destination, max_events=2) == 1
        assert received == [second]
        assert buffer.status == TelemetryStatus(0, 0, 1)

    asyncio.run(scenario())


def test_managed_delivery_writes_json_lines_and_bounds_its_final_batch() -> None:
    async def scenario() -> None:
        buffer = TelemetryBuffer(4)
        events = [_event() for _ in range(4)]
        assert buffer.offer(events[0])
        first_delivered = asyncio.Event()
        lines: list[bytes] = []

        class Stream:
            def write(self, data: bytes) -> None:
                lines.append(data)

            async def drain(self) -> None:
                first_delivered.set()

        destination = JsonLinesTelemetryDestination(Stream())
        async with buffer.delivery(destination, interval_seconds=60, batch_size=2):
            await asyncio.wait_for(first_delivered.wait(), timeout=1)
            for event in events[1:]:
                assert buffer.offer(event)
            with pytest.raises(RuntimeError, match="already running"):
                async with buffer.delivery(
                    destination, interval_seconds=1, batch_size=1
                ):
                    pytest.fail("A second worker must not consume the same buffer")
        assert buffer.status == TelemetryStatus(1, 0, 0)
        assert all(line.endswith(b"\n") and line.count(b"\n") == 1 for line in lines)
        assert [json.loads(line) for line in lines] == [
            event.as_document() for event in events[:3]
        ]
        async with buffer.delivery(destination, interval_seconds=60, batch_size=2):
            pass
        assert json.loads(lines[-1]) == events[-1].as_document()
        assert buffer.status.pending == 0

    asyncio.run(scenario())


def test_managed_delivery_cancels_in_flight_write_when_operation_fails() -> None:
    async def scenario() -> None:
        buffer = TelemetryBuffer(2)
        assert buffer.offer(_event())
        started = asyncio.Event()
        cancelled = asyncio.Event()

        class Destination:
            async def write(self, event: OperationalEvent) -> None:
                started.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

        with pytest.raises(ValueError, match="fixture operational failure"):
            async with buffer.delivery(
                Destination(), interval_seconds=60, batch_size=1
            ):
                await asyncio.wait_for(started.wait(), timeout=1)
                raise ValueError("fixture operational failure")
        assert cancelled.is_set()
        assert buffer.status == TelemetryStatus(0, 0, 1)

    asyncio.run(scenario())
