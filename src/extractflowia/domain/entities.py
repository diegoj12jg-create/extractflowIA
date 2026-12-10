"""Domain-independent research subjects and their project membership."""

from dataclasses import dataclass
from datetime import datetime

from .identity import EntityGroupId, EntityId, ProjectId
from .temporal import timestamp_utc


@dataclass(frozen=True, slots=True)
class Project:
    id: ProjectId
    name: str
    created_at: datetime
    updated_at: datetime
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "created_at", timestamp_utc(self.created_at))
        object.__setattr__(self, "updated_at", timestamp_utc(self.updated_at))
        if not self.name.strip():
            raise ValueError("A project name is required")
        if self.updated_at < self.created_at:
            raise ValueError("A project update cannot predate its creation")


@dataclass(frozen=True, slots=True)
class ExternalIdentifier:
    namespace: str
    value: str

    def __post_init__(self) -> None:
        if not self.namespace.strip() or not self.value.strip():
            raise ValueError("An external identifier requires a namespace and value")


@dataclass(frozen=True, slots=True)
class Entity:
    id: EntityId
    project_id: ProjectId
    name: str
    entity_type: str
    created_at: datetime
    updated_at: datetime
    aliases: tuple[str, ...] = ()
    external_ids: tuple[ExternalIdentifier, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "created_at", timestamp_utc(self.created_at))
        object.__setattr__(self, "updated_at", timestamp_utc(self.updated_at))
        if not self.name.strip() or not self.entity_type.strip():
            raise ValueError("An entity requires a name and type")
        if self.updated_at < self.created_at:
            raise ValueError("An entity update cannot predate its creation")


@dataclass(frozen=True, slots=True)
class EntityGroup:
    id: EntityGroupId
    project_id: ProjectId
    name: str
    members: frozenset[EntityId]

    def __post_init__(self) -> None:
        if not self.name.strip() or "\0" in self.name:
            raise ValueError("An entity group requires a valid name")
        if len(self.members) > 10_000:
            raise ValueError("An entity group can contain at most 10000 members")
