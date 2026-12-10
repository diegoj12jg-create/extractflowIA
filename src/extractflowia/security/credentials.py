"""Non-secret references and lifecycle metadata for credentials."""

from dataclasses import dataclass, replace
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
class ActiveCredentialReference:
    """Resolve the active version of this credential for each new use."""

    id: CredentialId


@dataclass(frozen=True, slots=True)
class SecretLocator:
    provider: str
    key: str

    def __post_init__(self) -> None:
        if not self.provider.strip() or not self.key.strip():
            raise ValueError("A secret locator requires a provider and a key")


class CredentialStatus(StrEnum):
    STAGED = "staged"
    ACTIVE = "active"
    DISABLED = "disabled"


@dataclass(frozen=True, slots=True)
class CredentialMetadata:
    reference: CredentialReference
    category: CredentialCategory
    service_id: str
    locator: SecretLocator
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    status: CredentialStatus = CredentialStatus.ACTIVE
    registered_at: datetime | None = None
    validated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.service_id.strip():
            raise ValueError("A credential service is required")
        if not isinstance(self.status, CredentialStatus):
            raise ValueError("Invalid credential status")
        for attribute in ("expires_at", "revoked_at", "registered_at", "validated_at"):
            value = getattr(self, attribute)
            if value is not None:
                object.__setattr__(self, attribute, timestamp_utc(value))

    def allows_new_use_at(self, now: datetime) -> bool:
        now = timestamp_utc(now)
        return (
            self.status is CredentialStatus.ACTIVE
            and self.revoked_at is None
            and (self.expires_at is None or self.expires_at > now)
        )

    def stage_replacement(
        self,
        locator: SecretLocator,
        now: datetime,
        *,
        expires_at: datetime | None = None,
    ) -> "CredentialMetadata":
        """Prepare a new record without changing the prior version or its bindings."""
        registered_at = timestamp_utc(now)
        if self.status is CredentialStatus.STAGED:
            raise ValueError("A staged credential cannot be the basis for rotation")
        if self.registered_at is not None and registered_at < self.registered_at:
            raise ValueError("A replacement cannot predate the prior registration")
        if expires_at is not None and timestamp_utc(expires_at) <= registered_at:
            raise ValueError(
                "A replacement credential must be valid after registration"
            )
        return CredentialMetadata(
            reference=CredentialReference(
                self.reference.id, self.reference.version + 1
            ),
            category=self.category,
            service_id=self.service_id,
            locator=locator,
            expires_at=expires_at,
            status=CredentialStatus.STAGED,
            registered_at=registered_at,
        )

    def record_validation(self, now: datetime) -> "CredentialMetadata":
        """Record a successful check performed by an authorized application service."""
        validated_at = timestamp_utc(now)
        if self.status is not CredentialStatus.STAGED or self.revoked_at is not None:
            raise ValueError(
                "Only a staged, unrevoked replacement can record validation"
            )
        if self.registered_at is not None and validated_at < self.registered_at:
            raise ValueError("Validation cannot predate registration")
        if self.expires_at is not None and self.expires_at <= validated_at:
            raise ValueError(
                "An expired credential cannot record successful validation"
            )
        if self.validated_at is not None and validated_at < self.validated_at:
            raise ValueError("Validation cannot predate the previously recorded check")
        return replace(self, validated_at=validated_at)

    def activate(self, now: datetime) -> "CredentialMetadata":
        activation = timestamp_utc(now)
        if (
            self.status is not CredentialStatus.STAGED
            or self.revoked_at is not None
            or self.validated_at is None
            or activation < self.validated_at
            or (self.expires_at is not None and self.expires_at <= activation)
        ):
            raise ValueError("Activation requires a validated, unexpired replacement")
        return replace(self, status=CredentialStatus.ACTIVE)

    def disable(self) -> "CredentialMetadata":
        """Prevent new local use while preserving any revocation history."""
        if self.status is CredentialStatus.DISABLED:
            return self
        return replace(self, status=CredentialStatus.DISABLED)

    def revoke(self, now: datetime) -> "CredentialMetadata":
        """Prevent future local use while preserving the first revocation timestamp."""
        if self.revoked_at is not None:
            return self
        revoked_at = timestamp_utc(now)
        if self.registered_at is not None and revoked_at < self.registered_at:
            raise ValueError("Revocation cannot predate registration")
        return replace(self, status=CredentialStatus.DISABLED, revoked_at=revoked_at)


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
