"""Buffer optional technical events without blocking operational producers."""

import asyncio
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from math import isfinite

from extractflowia.ports.observability import (
    OperationalEvent,
    OperationalEventDestination,
    Severity,
)


@dataclass(frozen=True, slots=True)
class TelemetryStatus:
    pending: int
    dropped_on_overflow: int
    failed_delivery: int

    @property
    def degraded(self) -> bool:
        return self.dropped_on_overflow > 0 or self.failed_delivery > 0


class TelemetryBuffer:
    """A bounded buffer owned by one event loop, with explicit delivery."""

    def __init__(
        self,
        capacity: int,
        *,
        minimum_severity: Severity = Severity.INFO,
        delivery_timeout: float = 1.0,
    ) -> None:
        if type(capacity) is not int or capacity < 1:
            raise ValueError("Telemetry capacity must be a positive integer")
        if not isinstance(minimum_severity, Severity):
            raise ValueError("Telemetry requires a valid minimum severity")
        if isinstance(delivery_timeout, bool) or not (
            isfinite(delivery_timeout) and delivery_timeout > 0
        ):
            raise ValueError("Telemetry delivery timeout must be positive and finite")
        self._capacity = capacity
        self._minimum_severity = minimum_severity
        self._delivery_timeout = delivery_timeout
        self._events: deque[OperationalEvent] = deque()
        self._dropped_on_overflow = 0
        self._failed_delivery = 0
        self._draining = False
        self._delivery_running = False

    @property
    def status(self) -> TelemetryStatus:
        return TelemetryStatus(
            len(self._events), self._dropped_on_overflow, self._failed_delivery
        )

    def offer(self, event: OperationalEvent) -> bool:
        """Queue an eligible event immediately and drop the newest on overflow."""
        if not isinstance(event, OperationalEvent):
            raise TypeError("Only technical events can enter the telemetry buffer")
        if event.severity < self._minimum_severity:
            return False
        if len(self._events) >= self._capacity:
            self._dropped_on_overflow += 1
            return False
        self._events.append(event)
        return True

    async def drain(
        self, destination: OperationalEventDestination, *, max_events: int
    ) -> int:
        """Deliver one bounded batch without retrying uncertain deliveries."""
        if type(max_events) is not int or max_events < 1:
            raise ValueError("Telemetry batch size must be a positive integer")
        if self._draining:
            return 0
        self._draining = True
        delivered = 0
        try:
            for _ in range(min(max_events, len(self._events))):
                event = self._events.popleft()
                try:
                    async with asyncio.timeout(self._delivery_timeout):
                        await destination.write(event)
                except asyncio.CancelledError:
                    self._failed_delivery += 1
                    task = asyncio.current_task()
                    if task is None or task.cancelling():
                        raise
                except Exception:
                    self._failed_delivery += 1
                else:
                    delivered += 1
        finally:
            self._draining = False
        return delivered

    @asynccontextmanager
    async def delivery(
        self,
        destination: OperationalEventDestination,
        *,
        interval_seconds: float,
        batch_size: int,
    ) -> AsyncIterator[None]:
        """Run periodic delivery and attempt one final batch on normal shutdown."""
        if isinstance(interval_seconds, bool) or not (
            isfinite(interval_seconds) and interval_seconds > 0
        ):
            raise ValueError("Telemetry delivery interval must be positive and finite")
        if type(batch_size) is not int or batch_size < 1:
            raise ValueError("Telemetry batch size must be a positive integer")
        if self._delivery_running:
            raise RuntimeError("Telemetry delivery is already running")
        self._delivery_running = True
        stop = asyncio.Event()

        async def run() -> None:
            while not stop.is_set():
                await self.drain(destination, max_events=batch_size)
                try:
                    await asyncio.wait_for(stop.wait(), timeout=interval_seconds)
                except TimeoutError:
                    continue

        worker = asyncio.create_task(run())
        try:
            yield
            stop.set()
            await worker
            await self.drain(destination, max_events=batch_size)
        finally:
            try:
                if not worker.done():
                    worker.cancel()
                    await asyncio.gather(worker, return_exceptions=True)
            finally:
                self._delivery_running = False
