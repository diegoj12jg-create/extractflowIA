"""Shared limits and data types for declarative configuration input."""

from decimal import Decimal
from typing import BinaryIO

type ConfigInput = (
    str | int | Decimal | bool | None | list[ConfigInput] | dict[str, ConfigInput]
)

MAX_NESTING = 64
_READ_CHUNK = 64 * 1024


def read_utf8(
    stream: BinaryIO, max_bytes: int, label: str, error: type[ValueError]
) -> str:
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("The byte limit must be a positive integer")
    raw = bytearray()
    while len(raw) <= max_bytes:
        chunk = stream.read(min(_READ_CHUNK, max_bytes + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    if len(raw) > max_bytes:
        raise error(f"{label} input exceeds the byte limit")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    raise error(f"{label} input must use UTF-8")
