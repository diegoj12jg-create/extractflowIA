"""Provider-independent, versioned descriptions of extraction knowledge."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from .variables import VariableDefinition


class PluginCategory(StrEnum):
    CORE = "core"
    DOMAIN = "domain"
    THESIS = "thesis"


@dataclass(frozen=True, slots=True)
class PluginReference:
    id: UUID
    version: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not self.version.strip():
            raise ValueError("A plugin reference requires an ID and version")


@dataclass(frozen=True, slots=True)
class PluginManifest:
    reference: PluginReference
    name: str
    description: str
    category: PluginCategory
    variables: tuple[VariableDefinition, ...]
    author: str | None = None
    tags: frozenset[str] = frozenset()
    compatible_framework_versions: frozenset[str] = frozenset()
    dependencies: tuple[PluginReference, ...] = ()
    terminology: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if (
            not self.name.strip()
            or not self.description.strip()
            or not isinstance(self.category, PluginCategory)
        ):
            raise ValueError("A plugin requires a name, description and category")
        variables = {item.reference.variable_id for item in self.variables}
        if not variables or len(variables) != len(self.variables):
            raise ValueError(
                "A plugin must define at least one variable and use each identity once"
            )
        dependency_ids = {item.id for item in self.dependencies}
        if self.reference.id in dependency_ids or len(dependency_ids) != len(
            self.dependencies
        ):
            raise ValueError(
                "A plugin requires distinct dependencies other than itself"
            )
        if len({term for term, _ in self.terminology}) != len(self.terminology):
            raise ValueError("Plugin terminology must use distinct terms")
