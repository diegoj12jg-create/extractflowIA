"""Bounded parsing for untrusted JSON configuration objects."""

import json
from decimal import Decimal, InvalidOperation
from typing import BinaryIO, Never, cast

type JsonInput = (
    str | int | Decimal | bool | None | list[JsonInput] | dict[str, JsonInput]
)

_READ_CHUNK = 64 * 1024
_MAX_NESTING = 64


class InvalidJsonInput(ValueError):
    """The input exceeds a limit or is unsafe to interpret as configuration."""


def read_json_object(
    stream: BinaryIO, *, max_bytes: int, max_depth: int = _MAX_NESTING
) -> dict[str, JsonInput]:
    """Read a UTF-8 JSON object. Application-specific schema checks follow parsing."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("The byte limit must be a positive integer")
    if type(max_depth) is not int or not 1 <= max_depth <= _MAX_NESTING:
        raise ValueError(f"The nesting limit must be between 1 and {_MAX_NESTING}")

    raw = bytearray()
    while len(raw) <= max_bytes:
        chunk = stream.read(min(_READ_CHUNK, max_bytes + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    if len(raw) > max_bytes:
        raise InvalidJsonInput("JSON input exceeds the byte limit")

    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        content = None
    if content is None:
        raise InvalidJsonInput("JSON input must use UTF-8")

    _check_depth(content, max_depth)
    try:
        document = cast(
            JsonInput,
            json.loads(
                content,
                object_pairs_hook=_unique_keys,
                parse_float=Decimal,
                parse_constant=_reject_constant,
            ),
        )
    except InvalidJsonInput:
        raise
    except (InvalidOperation, ValueError):
        # Parser exceptions may retain the original input or a fragment of it.
        pass
    else:
        if isinstance(document, dict):
            return document
        raise InvalidJsonInput("Expected a JSON object at the root")
    raise InvalidJsonInput("Malformed JSON input")


def _check_depth(content: str, limit: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in content:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > limit:
                raise InvalidJsonInput("JSON input exceeds the nesting limit")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise InvalidJsonInput("Malformed JSON input")


def _unique_keys(pairs: list[tuple[str, JsonInput]]) -> dict[str, JsonInput]:
    result: dict[str, JsonInput] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidJsonInput("JSON object contains duplicate keys")
        result[key] = value
    return result


def _reject_constant(_value: str) -> Never:
    raise InvalidJsonInput("JSON numbers must be finite")
