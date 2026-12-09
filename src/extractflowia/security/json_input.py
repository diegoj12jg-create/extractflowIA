"""Bounded parsing for untrusted JSON configuration objects."""

import json
from decimal import Decimal, InvalidOperation
from typing import BinaryIO, Never, cast

from .config_input import MAX_NESTING, ConfigInput, read_utf8

type JsonInput = ConfigInput


class InvalidJsonInput(ValueError):
    """The input exceeds a limit or is unsafe to interpret as configuration."""


def read_json_object(
    stream: BinaryIO, *, max_bytes: int, max_depth: int = MAX_NESTING
) -> dict[str, JsonInput]:
    """Read a UTF-8 JSON object. Application-specific schema checks follow parsing."""
    if type(max_depth) is not int or not 1 <= max_depth <= MAX_NESTING:
        raise ValueError(f"The nesting limit must be between 1 and {MAX_NESTING}")
    content = read_utf8(stream, max_bytes, "JSON", InvalidJsonInput)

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
