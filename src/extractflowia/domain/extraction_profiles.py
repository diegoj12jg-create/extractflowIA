"""Reusable extraction knowledge selection and execution-specific overrides."""

from dataclasses import dataclass
from uuid import UUID

from .identity import VariableId
from .plugins import PluginReference


@dataclass(frozen=True, slots=True)
class ExtractionProfileReference:
    id: UUID
    version: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not self.version.strip():
            raise ValueError(
                "An extraction profile reference requires an ID and version"
            )


@dataclass(frozen=True, slots=True)
class ExtractionProfile:
    id: UUID
    version: str
    name: str
    description: str
    plugins: frozenset[PluginReference]
    excluded_variables: frozenset[VariableId] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not all(
            value.strip() for value in (self.version, self.name, self.description)
        ):
            raise ValueError(
                "An extraction profile requires identity, version, name and description"
            )


@dataclass(frozen=True, slots=True)
class ExecutionSelection:
    plugins: frozenset[PluginReference] | None = None
    include_variables: frozenset[VariableId] = frozenset()
    exclude_variables: frozenset[VariableId] = frozenset()

    def __post_init__(self) -> None:
        if self.include_variables & self.exclude_variables:
            raise ValueError("A variable cannot be both included and excluded")
