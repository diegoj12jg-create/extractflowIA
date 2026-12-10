"""Versioned definitions for domain-independent extraction variables."""

from dataclasses import dataclass
from decimal import Decimal

from .identity import VariableDefinitionRef, VariableId
from .values import CanonicalValue, ValueKind, ValueMetadata

_NUMERIC = frozenset({ValueKind.INTEGER, ValueKind.DECIMAL, ValueKind.FLOAT})


@dataclass(frozen=True, slots=True)
class VariableDefinition:
    reference: VariableDefinitionRef
    name: str
    description: str
    kind: ValueKind
    required: bool = False
    category: str | None = None
    display_order: int | None = None
    metadata: ValueMetadata = ValueMetadata()
    allowed_values: frozenset[str] = frozenset()
    minimum_value: Decimal | None = None
    maximum_value: Decimal | None = None
    extraction_instructions: str | None = None
    explanation_required: bool = False
    dependencies: frozenset[VariableId] = frozenset()

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.description.strip():
            raise ValueError("A variable definition requires a name and description")
        if not isinstance(self.kind, ValueKind):
            raise ValueError("Invalid variable data type")
        if (
            type(self.required) is not bool
            or type(self.explanation_required) is not bool
        ):
            raise ValueError("Variable definition flags must be booleans")
        if self.display_order is not None and (
            type(self.display_order) is not int or self.display_order < 0
        ):
            raise ValueError("Variable display order must be a non-negative integer")
        if self.reference.variable_id in self.dependencies:
            raise ValueError("A variable cannot depend on itself")
        if (self.kind is ValueKind.ENUM) != bool(self.allowed_values):
            raise ValueError(
                "Allowed values are required exclusively for enum definitions"
            )
        if any(
            not isinstance(option, str) or not option.strip()
            for option in self.allowed_values
        ):
            raise ValueError("Enumeration options must be nonempty strings")
        low, high = self.minimum_value, self.maximum_value
        if any(
            bound is not None
            and (not isinstance(bound, Decimal) or not bound.is_finite())
            for bound in (low, high)
        ):
            raise ValueError("Variable bounds must be finite decimals")
        if (low is not None or high is not None) and self.kind not in _NUMERIC:
            raise ValueError(
                "Only numeric variables support minimum and maximum values"
            )
        if low is not None and high is not None and low > high:
            raise ValueError("Variable minimum cannot exceed its maximum")

    def validate_value(self, value: CanonicalValue) -> None:
        """Validate a present value. Completeness is evaluated after selection."""
        if self.kind is not value.kind:
            raise ValueError("Value does not match the variable definition type")
        payload = value.payload
        if self.kind is ValueKind.ENUM and (
            not isinstance(payload, str) or payload not in self.allowed_values
        ):
            raise ValueError("Value is outside the variable enumeration")
        if self.minimum_value is None and self.maximum_value is None:
            return
        if not isinstance(payload, (int, float, Decimal)):
            raise ValueError("Expected a numeric variable value")
        number = (
            Decimal(str(payload)) if isinstance(payload, float) else Decimal(payload)
        )
        if self.minimum_value is not None and number < self.minimum_value:
            raise ValueError("Value is below the variable minimum")
        if self.maximum_value is not None and number > self.maximum_value:
            raise ValueError("Value exceeds the variable maximum")
