"""Structured events for authoritative security audit records."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from extractflowia.domain.temporal import timestamp_utc

from .authorization import Principal


class SecurityAction(StrEnum):
    AUTHENTICATE = "authenticate"
    REGISTER_CREDENTIAL = "register_credential"
    VALIDATE_CREDENTIAL = "validate_credential"
    ACTIVATE_CREDENTIAL = "activate_credential"
    REVOKE_CREDENTIAL = "revoke_credential"
    ROTATE_CREDENTIAL = "rotate_credential"
    ENABLE_ACCOUNT = "enable_account"
    DISABLE_ACCOUNT = "disable_account"
    GRANT_ROLE = "grant_role"
    REVOKE_ROLE = "revoke_role"
    REGISTER_ARTIFACT = "register_artifact"
    INSPECT_ARTIFACT = "inspect_artifact"
    READ_ARTIFACT = "read_artifact"
    RETIRE_ARTIFACT = "retire_artifact"
    REQUEST_ARTIFACT_PURGE = "request_artifact_purge"
    COMPLETE_ARTIFACT_PURGE = "complete_artifact_purge"
    LIST_PENDING_ARTIFACTS = "list_pending_artifacts"
    LIST_ARTIFACT_INVENTORY = "list_artifact_inventory"
    RECONCILE_ARTIFACT = "reconcile_artifact"


class AuditOutcome(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"


@dataclass(frozen=True, slots=True)
class SecurityAuditEvent:
    id: UUID
    occurred_at: datetime
    action: SecurityAction
    outcome: AuditOutcome
    correlation_id: UUID
    actor: Principal | None
    resource_id: UUID | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "occurred_at", timestamp_utc(self.occurred_at))


class SecurityAuditStore(Protocol):
    async def append(self, event: SecurityAuditEvent) -> None:
        """Persist the event durably or raise if persistence cannot be confirmed."""
        ...
