import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest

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
