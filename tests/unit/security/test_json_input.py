from decimal import Decimal
from io import BytesIO

import pytest

from extractflowia.security.json_input import InvalidJsonInput, read_json_object


class ShortReads(BytesIO):
    def read(self, size: int | None = -1, /) -> bytes:
        return super().read(2 if size is None or size < 0 else min(2, size))


def test_json_read_handles_short_chunks_at_exact_byte_limit() -> None:
    content = '{"value":0.1000000000000000002,"label":"café","enabled":false}'.encode()
    assert read_json_object(ShortReads(content), max_bytes=len(content)) == {
        "value": Decimal("0.1000000000000000002"),
        "label": "café",
        "enabled": False,
    }


def test_oversized_input_stops_after_one_extra_byte() -> None:
    stream = ShortReads(b'{"payload":"' + b"x" * 100 + b'"}')
    with pytest.raises(InvalidJsonInput, match="byte limit"):
        read_json_object(stream, max_bytes=16)
    assert stream.tell() == 17


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b'{"nested":{"value":1,"value":2}}', "duplicate keys"),
        (rb'{"key":null,"\u006bey":0}', "duplicate keys"),
        (b'{"n":NaN}', "finite"),
        (b'{"n":Infinity}', "finite"),
        (b'{"n":-Infinity}', "finite"),
        (b"[]", "object at the root"),
        (b"null", "object at the root"),
        (b'{"payload":"\xff"}', "UTF-8"),
        (b'{"sensitive fixture": }', "Malformed JSON"),
    ],
)
def test_json_rejects_unsafe_input_without_leaking_details(
    payload: bytes, message: str
) -> None:
    with pytest.raises(InvalidJsonInput, match=message) as error:
        read_json_object(BytesIO(payload), max_bytes=512)
    assert error.value.__context__ is None
    assert "sensitive fixture" not in str(error.value)


def test_depth_limit_ignores_brackets_inside_strings_and_counts_containers() -> None:
    payload = rb'{"text":"\"{[[[[","child":[{}]}'
    assert (
        read_json_object(BytesIO(payload), max_bytes=128, max_depth=3)["text"]
        == '"{[[[['
    )
    with pytest.raises(InvalidJsonInput, match="nesting limit"):
        read_json_object(BytesIO(payload), max_bytes=128, max_depth=2)
