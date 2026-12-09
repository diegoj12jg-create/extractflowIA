"""Non-secret references and lifecycle metadata for credentials."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import NewType
from uuid import UUID

from extractflowia.domain.temporal import timestamp_utc

CredentialId = NewType("CredentialId", UUID)


class CredentialCategory(StrEnum):
    AI_PROVIDER = "ai_provider"
    INFORMATION_SOURCE = "information_source"
    DATABASE = "database"
    STORAGE = "storage"
    CLOUD = "cloud"
    INFRASTRUCTURE = "infrastructure"
    APPLICATION = "application"
    ENCRYPTION = "encryption"
    INTEGRATION = "integration"


@dataclass(frozen=True, slots=True)
class CredentialReference:
    id: CredentialId
    version: int

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version < 1:
            raise ValueError("Credential versions must be positive integers")


@dataclass(frozen=True, slots=True)
class SecretLocator:
    provider: str
    key: str

    def __post_init__(self) -> None:
        if not self.provider.strip() or not self.key.strip():
            raise ValueError("A secret locator requires a provider and a key")


@dataclass(frozen=True, slots=True)
class CredentialMetadata:
    reference: CredentialReference
    category: CredentialCategory
    service_id: str
    locator: SecretLocator
    expires_at: datetime | None = None
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.service_id.strip():
            raise ValueError("A credential service is required")
        if self.expires_at is not None:
            object.__setattr__(self, "expires_at", timestamp_utc(self.expires_at))
        if self.revoked_at is not None:
            object.__setattr__(self, "revoked_at", timestamp_utc(self.revoked_at))


@dataclass(frozen=True, slots=True)
class SecretAccess:
    """Operation context supplied by a trusted application service."""

    actor_id: str
    operation: str
    category: CredentialCategory
    service_id: str

    def __post_init__(self) -> None:
        if not all(
            item.strip() for item in (self.actor_id, self.operation, self.service_id)
        ):
            raise ValueError("Secret access requires an actor, operation and service")
