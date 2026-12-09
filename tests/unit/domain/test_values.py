import json
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from extractflowia.domain.values import (
    CanonicalValue,
    JsonValue,
    ValueKind,
    ValuePayload,
    decode_value,
    encode_value,
)


@pytest.mark.parametrize(
    "value",
    [
        None,
        CanonicalValue(ValueKind.STRING, ""),
        CanonicalValue(ValueKind.INTEGER, 0),
        CanonicalValue(ValueKind.BOOLEAN, False),
        CanonicalValue(ValueKind.DECIMAL, Decimal("999999999999999999.001200")),
        CanonicalValue(ValueKind.FLOAT, 0.125),
        CanonicalValue(ValueKind.DATE, date(2024, 2, 29)),
        CanonicalValue(ValueKind.DATETIME, datetime(2024, 2, 29, 12, tzinfo=UTC)),
        CanonicalValue.enum("verified", frozenset({"verified", "unknown"})),
        CanonicalValue(ValueKind.LIST, (CanonicalValue(ValueKind.BOOLEAN, False),)),
        CanonicalValue(
            ValueKind.OBJECT,
            (
                (
                    "items",
                    CanonicalValue(
                        ValueKind.LIST, (CanonicalValue(ValueKind.INTEGER, 0),)
                    ),
                ),
            ),
        ),
    ],
)
def test_canonical_values_round_trip_through_json(value: CanonicalValue | None) -> None:
    serialized = encode_value(value)
    restored = decode_value(json.loads(json.dumps(serialized)))
    assert restored == value
    assert encode_value(restored) == serialized


@pytest.mark.parametrize(
    ("kind", "payload"),
    [
        (ValueKind.INTEGER, False),
        (ValueKind.BOOLEAN, 0),
        (ValueKind.DECIMAL, 1.5),
        (ValueKind.DECIMAL, Decimal("NaN")),
        (ValueKind.FLOAT, float("inf")),
        (ValueKind.DATE, datetime(2024, 1, 1, tzinfo=UTC)),
        (ValueKind.DATETIME, datetime(2024, 1, 1)),
        (ValueKind.OBJECT, (("duplicate", CanonicalValue(ValueKind.INTEGER, 1)),) * 2),
    ],
)
def test_canonical_values_reject_invalid_payloads(
    kind: ValueKind, payload: ValuePayload
) -> None:
    with pytest.raises(ValueError):
        CanonicalValue(kind, payload)


def test_enum_options_must_be_declared() -> None:
    with pytest.raises(ValueError, match="outside the declared"):
        CanonicalValue.enum("unknown", frozenset({"verified"}))


def test_timestamps_normalize_to_utc_without_changing_the_instant() -> None:
    value = CanonicalValue(
        ValueKind.DATETIME,
        datetime(2024, 1, 1, 23, 30, tzinfo=timezone(timedelta(hours=-5))),
    )
    assert value.payload == datetime(2024, 1, 2, 4, 30, tzinfo=UTC)
    assert encode_value(value)["value"] == {
        "kind": "datetime",
        "payload": "2024-01-02T04:30:00+00:00",
    }


@pytest.mark.parametrize(
    "envelope",
    [
        {"version": True, "value": None},
        {"version": 2, "value": None},
        {"version": 1, "value": {"kind": "decimal", "payload": 0.5}},
        {"version": 1, "value": {"kind": "integer", "payload": False}},
        {"version": 1, "value": {"kind": "list", "payload": [None]}},
        {"version": 1, "value": {"kind": "decimal", "payload": "invalid"}},
        {"version": 1, "value": {"kind": "boolean"}},
    ],
)
def test_decode_rejects_unsupported_versions_and_malformed_values(
    envelope: JsonValue,
) -> None:
    with pytest.raises(ValueError):
        decode_value(envelope)
