"""Configure and run optional local telemetry with a trusted destination directory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import BinaryIO

from extractflowia.adapters.local_telemetry import LocalTelemetryDestination
from extractflowia.application.telemetry import TelemetryBuffer
from extractflowia.ports.observability import Severity
from extractflowia.security.json_input import InvalidJsonInput, read_json_object

_CONFIG_VERSION = 1
_OPTION_KEYS = frozenset(
    {
        "capacity",
        "batch_size",
        "interval_ms",
        "delivery_timeout_ms",
        "minimum_severity",
        "segment_bytes",
        "archives",
        "segment_age_seconds",
    }
)


class InvalidTelemetrySettings(ValueError):
    """The input violates the optional telemetry configuration contract."""


@dataclass(frozen=True, slots=True)
class TelemetrySettings:
    capacity: int = 256
    batch_size: int = 32
    interval_ms: int = 1000
    delivery_timeout_ms: int = 1000
    minimum_severity: Severity = Severity.INFO
    segment_bytes: int = 1024 * 1024
    archives: int = 3
    segment_age_seconds: int | None = None

    def __post_init__(self) -> None:
        limits = (
            (self.capacity, 65_536),
            (self.batch_size, 1000),
            (self.interval_ms, 3_600_000),
            (self.delivery_timeout_ms, 60_000),
            (self.segment_bytes, 1024**3),
            (self.archives, 32),
        )
        if any(
            type(value) is not int or not 1 <= value <= maximum
            for value, maximum in limits
        ):
            raise InvalidTelemetrySettings("Optional telemetry limits are out of range")
        if not isinstance(self.minimum_severity, Severity):
            raise InvalidTelemetrySettings("Invalid optional telemetry severity")
        age = self.segment_age_seconds
        if age is not None and (
            type(age) is not int or not 1 <= age <= 365 * 24 * 3600
        ):
            raise InvalidTelemetrySettings(
                "Optional telemetry segment age is out of range"
            )


def read_telemetry_settings(stream: BinaryIO) -> TelemetrySettings:
    """Read bounded JSON configuration without performing I/O on the log destination."""
    try:
        document = read_json_object(stream, max_bytes=8192, max_depth=2)
    except (InvalidJsonInput, OSError):
        raise InvalidTelemetrySettings(
            "Optional telemetry settings could not be read"
        ) from None
    version = document.pop("version", None)
    if type(version) is not int or version != _CONFIG_VERSION:
        raise InvalidTelemetrySettings(
            "Unsupported optional telemetry configuration version"
        )
    if document.keys() - _OPTION_KEYS:
        raise InvalidTelemetrySettings("Unexpected optional telemetry fields")

    defaults = TelemetrySettings()

    def integer(key: str, fallback: int) -> int:
        value = document.get(key, fallback)
        if type(value) is not int:
            raise InvalidTelemetrySettings("Optional telemetry limits must be integers")
        return value

    severity = document.get("minimum_severity", defaults.minimum_severity.name)
    if not isinstance(severity, str) or severity.upper() not in Severity.__members__:
        raise InvalidTelemetrySettings("Invalid optional telemetry severity")
    age = document.get("segment_age_seconds")
    if age is not None and type(age) is not int:
        raise InvalidTelemetrySettings("Optional telemetry limits must be integers")
    return TelemetrySettings(
        capacity=integer("capacity", defaults.capacity),
        batch_size=integer("batch_size", defaults.batch_size),
        interval_ms=integer("interval_ms", defaults.interval_ms),
        delivery_timeout_ms=integer(
            "delivery_timeout_ms", defaults.delivery_timeout_ms
        ),
        minimum_severity=Severity[severity.upper()],
        segment_bytes=integer("segment_bytes", defaults.segment_bytes),
        archives=integer("archives", defaults.archives),
        segment_age_seconds=age,
    )


@asynccontextmanager
async def open_local_telemetry(
    directory: Path, settings: TelemetrySettings
) -> AsyncIterator[TelemetryBuffer]:
    """Start optional telemetry using a directory chosen by trusted deployment code."""
    buffer = TelemetryBuffer(
        settings.capacity,
        minimum_severity=settings.minimum_severity,
        delivery_timeout=settings.delivery_timeout_ms / 1000,
    )
    age = settings.segment_age_seconds
    destination = LocalTelemetryDestination(
        directory,
        segment_bytes=settings.segment_bytes,
        archives=settings.archives,
        segment_age=timedelta(seconds=age) if age is not None else None,
    )
    async with buffer.delivery(
        destination,
        interval_seconds=settings.interval_ms / 1000,
        batch_size=settings.batch_size,
    ):
        yield buffer
