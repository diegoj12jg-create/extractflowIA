"""Write one structured JSON event per line to a caller-owned stream."""

import json
from typing import Protocol

from extractflowia.ports.observability import OperationalEvent


class AsyncEventStream(Protocol):
    def write(self, data: bytes) -> None: ...

    async def drain(self) -> None: ...


class JsonLinesTelemetryDestination:
    def __init__(self, stream: AsyncEventStream) -> None:
        self._stream = stream

    async def write(self, event: OperationalEvent) -> None:
        self._stream.write(encode_event_line(event))
        await self._stream.drain()


def encode_event_line(event: OperationalEvent) -> bytes:
    payload = json.dumps(event.as_document(), separators=(",", ":"))
    return payload.encode("utf-8") + b"\n"
