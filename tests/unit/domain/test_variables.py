from dataclasses import replace
from decimal import Decimal
from uuid import uuid4

import pytest

from extractflowia.domain.identity import VariableDefinitionRef, VariableId
from extractflowia.domain.values import CanonicalValue, ValueKind
from extractflowia.domain.variables import VariableDefinition

REFERENCE = VariableDefinitionRef(VariableId(uuid4()), "v1")


def test_variable_definition_validates_exact_numeric_boundaries() -> None:
    definition = VariableDefinition(
        REFERENCE,
        "Fixture",
        "Measured amount",
        ValueKind.DECIMAL,
        minimum_value=Decimal("0.10000000000000000001"),
        maximum_value=Decimal("2.50"),
    )
    definition.validate_value(
        CanonicalValue(ValueKind.DECIMAL, Decimal("0.10000000000000000001"))
    )
    definition.validate_value(CanonicalValue(ValueKind.DECIMAL, Decimal("2.50")))
    with pytest.raises(ValueError, match="below"):
        definition.validate_value(CanonicalValue(ValueKind.DECIMAL, Decimal("0.1")))
    with pytest.raises(ValueError, match="exceeds"):
        definition.validate_value(CanonicalValue(ValueKind.DECIMAL, Decimal("2.51")))
    with pytest.raises(ValueError, match="definition type"):
        definition.validate_value(CanonicalValue(ValueKind.FLOAT, 1.0))


def test_definition_checks_enum_membership_and_rejects_invalid_rules() -> None:
    definition = VariableDefinition(
        REFERENCE,
        "Fixture",
        "Observed category",
        ValueKind.ENUM,
        allowed_values=frozenset({"first", "second"}),
    )
    definition.validate_value(CanonicalValue(ValueKind.ENUM, "first"))
    with pytest.raises(ValueError, match="enumeration"):
        definition.validate_value(CanonicalValue(ValueKind.ENUM, "third"))
    with pytest.raises(ValueError, match="Allowed values"):
        replace(definition, allowed_values=frozenset())
    with pytest.raises(ValueError, match="numeric"):
        replace(definition, minimum_value=Decimal("1"))
    with pytest.raises(ValueError, match="depend on itself"):
        replace(definition, dependencies=frozenset({REFERENCE.variable_id}))
    updated = replace(definition, reference=replace(REFERENCE, version="v2"))
    assert updated.reference.variable_id == definition.reference.variable_id
    assert updated.reference != definition.reference
