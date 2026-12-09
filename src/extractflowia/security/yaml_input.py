"""Bounded YAML parsing for declarative plugins and extraction profiles."""

import re
from decimal import Decimal, InvalidOperation
from typing import BinaryIO

import yaml
from yaml.events import (
    AliasEvent,
    DocumentStartEvent,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from .config_input import MAX_NESTING, ConfigInput, read_utf8

_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)")
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


class InvalidYamlInput(ValueError):
    """The YAML document uses unsupported constructs or exceeds a resource limit."""


def read_yaml_object(
    stream: BinaryIO, *, max_bytes: int, max_depth: int = MAX_NESTING
) -> dict[str, ConfigInput]:
    """Read one UTF-8 mapping with JSON scalar spellings in plain values."""
    if type(max_depth) is not int or not 1 <= max_depth <= MAX_NESTING:
        raise ValueError(f"The nesting limit must be between 1 and {MAX_NESTING}")
    content = read_utf8(stream, max_bytes, "YAML", InvalidYamlInput)

    try:
        _check_events(content, max_depth)
        root = yaml.compose(content, Loader=yaml.BaseLoader)
        if not isinstance(root, MappingNode):
            raise InvalidYamlInput("Expected a YAML mapping at the root")
        return _read_mapping(root)
    except InvalidYamlInput:
        raise
    except (yaml.YAMLError, InvalidOperation, ValueError):
        # Parser errors can include source text.
        pass
    raise InvalidYamlInput("Malformed YAML input")


def _check_events(content: str, limit: int) -> None:
    depth = 0
    seen_document = False
    for event in yaml.parse(content, Loader=yaml.BaseLoader):
        if isinstance(event, DocumentStartEvent):
            if seen_document:
                raise InvalidYamlInput("Expected a single YAML document")
            seen_document = True
        if isinstance(event, AliasEvent):
            raise InvalidYamlInput("YAML aliases are not supported")
        if isinstance(event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)):
            if event.anchor is not None or event.tag is not None:
                raise InvalidYamlInput(
                    "YAML anchors and explicit tags are not supported"
                )
        if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
            depth += 1
            if depth > limit:
                raise InvalidYamlInput("YAML input exceeds the nesting limit")
        elif isinstance(event, (MappingEndEvent, SequenceEndEvent)):
            depth -= 1


def _read_mapping(node: MappingNode) -> dict[str, ConfigInput]:
    result: dict[str, ConfigInput] = {}
    for key_node, value_node in node.value:
        if not isinstance(key_node, ScalarNode):
            raise InvalidYamlInput("YAML mapping keys must be strings")
        key = _read_scalar(key_node)
        if not isinstance(key, str) or (key == "<<" and key_node.style is None):
            raise InvalidYamlInput(
                "YAML mapping keys must be strings without merge directives"
            )
        if key in result:
            raise InvalidYamlInput("YAML mapping contains duplicate keys")
        result[key] = _read_node(value_node)
    return result


def _read_node(node: Node) -> ConfigInput:
    if isinstance(node, ScalarNode):
        return _read_scalar(node)
    if isinstance(node, SequenceNode):
        return [_read_node(item) for item in node.value]
    if isinstance(node, MappingNode):
        return _read_mapping(node)
    raise InvalidYamlInput("Unsupported YAML node")


def _read_scalar(node: ScalarNode) -> str | int | Decimal | bool | None:
    text = node.value
    if not isinstance(text, str):
        raise InvalidYamlInput("YAML scalar must contain text")
    if node.style is not None:
        return text
    if text in ("", "null"):
        return None
    if text == "true":
        return True
    if text == "false":
        return False
    if _INTEGER.fullmatch(text):
        return int(text)
    if _NUMBER.fullmatch(text):
        return Decimal(text)
    return text
