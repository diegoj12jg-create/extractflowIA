"""Check which fields a trusted service may send for a specific operation."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType


class DataCategory(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    PERSONAL = "personal"
    CONFIDENTIAL = "confidential"
    CREDENTIAL = "credential"


class DisclosureDenied(PermissionError):
    """The requested data differs from the authorized outbound contract."""


@dataclass(frozen=True, slots=True)
class DisclosureTarget:
    """A configured connection and operation, obtained from trusted application state."""

    connection_id: str
    operation: str

    def __post_init__(self) -> None:
        if not self.connection_id.strip() or not self.operation.strip():
            raise ValueError("Disclosure requires a connection and operation")


@dataclass(frozen=True, slots=True)
class DisclosureField:
    """Classified outbound data prepared by a trusted application service."""

    category: DataCategory
    value: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.category, DataCategory) or type(self.value) is not bytes:
            raise ValueError("Disclosure fields require a data category and bytes")


@dataclass(frozen=True, slots=True)
class DisclosureRule:
    """Exact fields selected for an operation and their permitted classifications."""

    fields: Mapping[str, frozenset[DataCategory]]

    def __post_init__(self) -> None:
        fields = {
            name: frozenset(categories) for name, categories in self.fields.items()
        }
        for name, categories in fields.items():
            if not name.strip() or not categories:
                raise ValueError(
                    "Disclosure fields require a name and permitted categories"
                )
            if any(
                not isinstance(category, DataCategory)
                or category is DataCategory.CREDENTIAL
                for category in categories
            ):
                raise ValueError("Invalid data category in a disclosure rule")
        object.__setattr__(self, "fields", MappingProxyType(fields))


class DisclosurePolicy:
    """Deny unconfigured requests and return only authorized data fields."""

    def __init__(self, rules: Mapping[DisclosureTarget, DisclosureRule]) -> None:
        self._rules = dict(rules)

    def authorize(
        self, target: DisclosureTarget, fields: Mapping[str, DisclosureField]
    ) -> Mapping[str, bytes]:
        rule = self._rules.get(target)
        if rule is None:
            raise DisclosureDenied("External disclosure is not authorized")
        supplied = dict(fields)
        if supplied.keys() != rule.fields.keys():
            raise DisclosureDenied(
                "External disclosure fields do not match the operation"
            )
        for name, data in supplied.items():
            if (
                data.category is DataCategory.CREDENTIAL
                or data.category not in rule.fields[name]
            ):
                raise DisclosureDenied(
                    "External disclosure includes a prohibited data category"
                )
        return MappingProxyType({name: data.value for name, data in supplied.items()})
