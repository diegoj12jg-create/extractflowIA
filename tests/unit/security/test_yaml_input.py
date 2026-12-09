from decimal import Decimal
from io import BytesIO

import pytest

from extractflowia.security.yaml_input import InvalidYamlInput, read_yaml_object


def test_yaml_reads_a_declarative_mapping_without_implicit_date_or_octal_conversion() -> (
    None
):
    payload = b"""
plugin:
  id: public-research
  enabled: true
  decimal: 0.1000000000000000002
  count: 0
  missing:
  date: 2024-02-29
  code: 0010
  flag_text: "false"
  items:
    - null
    - 'null'
    - 1e3
"""
    assert read_yaml_object(BytesIO(payload), max_bytes=len(payload)) == {
        "plugin": {
            "id": "public-research",
            "enabled": True,
            "decimal": Decimal("0.1000000000000000002"),
            "count": 0,
            "missing": None,
            "date": "2024-02-29",
            "code": "0010",
            "flag_text": "false",
            "items": [None, "null", Decimal("1e3")],
        }
    }


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"outer: {inner: 1, inner: 2}", "duplicate keys"),
        (b'key: first\n"key": second', "duplicate keys"),
        (b"repeated: &name fixed\nshortcut: *name", "anchors"),
        (b"unbound: *name", "aliases"),
        (b"tagged: !!str explicit", "explicit tags"),
        (b"unsupported: !example scalar", "explicit tags"),
        (b"value: !!python/name:example.item", "explicit tags"),
        (b"<<: {example: 1}", "merge directives"),
        (b"true: value", "must be strings"),
        (b"? [key]: value", "must be strings"),
        (b"---\nalpha: 1\n---\nbeta: 2", "single YAML document"),
        (b"- an item", "mapping at the root"),
        (b"fixture-content: [unclosed", "Malformed YAML"),
        (b"key: \xff", "UTF-8"),
    ],
)
def test_yaml_rejects_unsafe_or_ambiguous_input_without_echoing_it(
    payload: bytes, message: str
) -> None:
    with pytest.raises(InvalidYamlInput, match=message) as failure:
        read_yaml_object(BytesIO(payload), max_bytes=256)
    assert "fixture-content" not in str(failure.value)
    assert failure.value.__context__ is None


def test_yaml_checks_limits_before_building_nested_objects() -> None:
    payload = b'root: [{node: "{[[["}]'
    assert read_yaml_object(BytesIO(payload), max_bytes=len(payload), max_depth=3)
    with pytest.raises(InvalidYamlInput, match="nesting limit"):
        read_yaml_object(BytesIO(payload), max_bytes=len(payload), max_depth=2)
    with pytest.raises(InvalidYamlInput, match="byte limit"):
        read_yaml_object(BytesIO(payload), max_bytes=len(payload) - 1)
