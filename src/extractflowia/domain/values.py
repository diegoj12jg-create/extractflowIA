"""Canonical values and the internal, versioned value envelope."""

from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from math import isfinite
from typing import cast

from .temporal import timestamp_utc

VALUE_CONTRACT_VERSION = 1


class ValueKind(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    DECIMAL = "decimal"
    FLOAT = "float"
    BOOLEAN = "boolean"
    DATE = "date"
    DATETIME = "datetime"
    ENUM = "enum"
    LIST = "list"
    OBJECT = "object"


type Scalar = str | int | Decimal | float | bool | date | datetime
type ObjectFields = tuple[tuple[str, CanonicalValue], ...]
type ValuePayload = Scalar | tuple[CanonicalValue, ...] | ObjectFields
type JsonValue = (
    str | int | float | bool | None | list[JsonValue] | dict[str, JsonValue]
)

_SCALAR_TYPES: dict[ValueKind, type[Scalar]] = {
    ValueKind.STRING: str,
    ValueKind.INTEGER: int,
    ValueKind.DECIMAL: Decimal,
    ValueKind.FLOAT: float,
    ValueKind.BOOLEAN: bool,
    ValueKind.DATE: date,
    ValueKind.DATETIME: datetime,
    ValueKind.ENUM: str,
}


@dataclass(frozen=True, slots=True)
class CanonicalValue:
    kind: ValueKind
    payload: ValuePayload

    def __post_init__(self) -> None:
        if self.kind is ValueKind.LIST:
            if not isinstance(self.payload, tuple) or not all(
                isinstance(item, CanonicalValue) for item in self.payload
            ):
                raise ValueError(
                    "A canonical list requires a tuple of canonical values"
                )
        elif self.kind is ValueKind.OBJECT:
            _validate_object(self.payload)
        elif type(self.payload) is not _SCALAR_TYPES[self.kind]:
            raise ValueError(f"Unexpected payload type for {self.kind}")

        if isinstance(self.payload, (Decimal, float)) and not _is_finite(self.payload):
            raise ValueError("Non-finite numbers are not canonical")
        if isinstance(self.payload, datetime):
            object.__setattr__(self, "payload", timestamp_utc(self.payload))

    @classmethod
    def enum(cls, option: str, allowed: frozenset[str]) -> "CanonicalValue":
        if option not in allowed:
            raise ValueError("The value is outside the declared enumeration")
        return cls(ValueKind.ENUM, option)


@dataclass(frozen=True, slots=True)
class ValueMetadata:
    unit: str | None = None
    currency: str | None = None
    precision: int | None = None

    def __post_init__(self) -> None:
        if self.precision is not None and self.precision < 0:
            raise ValueError("Precision must be non-negative")


def _validate_object(payload: ValuePayload) -> None:
    if not isinstance(payload, tuple):
        raise ValueError("A canonical object requires a tuple of fields")
    keys: set[str] = set()
    for field in payload:
        if (
            not isinstance(field, tuple)
            or len(field) != 2
            or not isinstance(field[0], str)
            or not isinstance(field[1], CanonicalValue)
        ):
            raise ValueError("A canonical object field requires a name and value")
        if field[0] in keys:
            raise ValueError("Duplicate canonical object field")
        keys.add(field[0])


def _is_finite(value: Decimal | float) -> bool:
    return value.is_finite() if isinstance(value, Decimal) else isfinite(value)


def encode_value(value: CanonicalValue | None) -> dict[str, JsonValue]:
    return {
        "version": VALUE_CONTRACT_VERSION,
        "value": None if value is None else _encode_node(value),
    }


def _encode_node(value: CanonicalValue) -> dict[str, JsonValue]:
    payload = value.payload
    encoded: JsonValue
    if isinstance(payload, Decimal):
        encoded = str(payload)
    elif isinstance(payload, date):
        encoded = payload.isoformat()
    elif isinstance(payload, tuple):
        if value.kind is ValueKind.OBJECT:
            fields = cast(ObjectFields, payload)
            encoded = {key: _encode_node(item) for key, item in fields}
        else:
            items = cast(tuple[CanonicalValue, ...], payload)
            encoded = [_encode_node(item) for item in items]
    else:
        encoded = payload
    return {"kind": value.kind.value, "payload": encoded}


def decode_value(envelope: JsonValue) -> CanonicalValue | None:
    if not isinstance(envelope, dict) or set(envelope) != {"version", "value"}:
        raise ValueError("Invalid canonical value envelope")
    version = envelope["version"]
    if type(version) is not int or version != VALUE_CONTRACT_VERSION:
        raise ValueError("Unsupported canonical value contract version")
    value = envelope["value"]
    return None if value is None else _decode_node(value)


def _decode_node(node: JsonValue) -> CanonicalValue:
    if not isinstance(node, dict) or set(node) != {"kind", "payload"}:
        raise ValueError("Invalid canonical value node")
    kind_name = node["kind"]
    if not isinstance(kind_name, str):
        raise ValueError("A canonical value kind must be a string")
    kind = ValueKind(kind_name)
    payload = node["payload"]
    if kind is ValueKind.LIST and isinstance(payload, list):
        return CanonicalValue(kind, tuple(_decode_node(item) for item in payload))
    if kind is ValueKind.OBJECT and isinstance(payload, dict):
        return CanonicalValue(
            kind, tuple((key, _decode_node(item)) for key, item in payload.items())
        )
    if isinstance(payload, str):
        try:
            match kind:
                case ValueKind.DECIMAL:
                    return CanonicalValue(kind, Decimal(payload))
                case ValueKind.DATE:
                    return CanonicalValue(kind, date.fromisoformat(payload))
                case ValueKind.DATETIME:
                    return CanonicalValue(kind, datetime.fromisoformat(payload))
        except (InvalidOperation, ValueError) as error:
            raise ValueError(f"Invalid serialized {kind} value") from error
        return CanonicalValue(kind, payload)
    if isinstance(payload, (int, float)):
        return CanonicalValue(kind, payload)
    raise ValueError(f"Invalid serialized {kind} value")
