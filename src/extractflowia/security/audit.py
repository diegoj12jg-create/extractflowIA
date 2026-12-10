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
    READ_SECURITY_AUDIT = "read_security_audit"
    REGISTER_CREDENTIAL = "register_credential"
    VALIDATE_CREDENTIAL = "validate_credential"
    ACTIVATE_CREDENTIAL = "activate_credential"
    DISABLE_CREDENTIAL = "disable_credential"
    REVOKE_CREDENTIAL = "revoke_credential"
    ROTATE_CREDENTIAL = "rotate_credential"
    ENABLE_ACCOUNT = "enable_account"
    DISABLE_ACCOUNT = "disable_account"
    GRANT_ROLE = "grant_role"
    REVOKE_ROLE = "revoke_role"
    CREATE_PROJECT = "create_project"
    UPDATE_PROJECT = "update_project"
    PREPARE_EXTRACTION = "prepare_extraction"
    CAPTURE_EXTRACTION_CONFIGURATION = "capture_extraction_configuration"
    READ_EXTRACTION_CONFIGURATION = "read_extraction_configuration"
    SAVE_SCHEMA_SNAPSHOT = "save_schema_snapshot"
    READ_SCHEMA_SNAPSHOT = "read_schema_snapshot"
    SAVE_EXTRACTION_PROFILE = "save_extraction_profile"
    READ_EXTRACTION_PROFILE = "read_extraction_profile"
    REVISE_EXTRACTION_PROFILE = "revise_extraction_profile"
    DUPLICATE_EXTRACTION_PROFILE = "duplicate_extraction_profile"
    SET_DEFAULT_EXTRACTION_PROFILE = "set_default_extraction_profile"
    READ_DEFAULT_EXTRACTION_PROFILE = "read_default_extraction_profile"
    REGISTER_PLUGIN = "register_plugin"
    REVISE_PLUGIN = "revise_plugin"
    DUPLICATE_PLUGIN = "duplicate_plugin"
    ACTIVATE_PLUGIN = "activate_plugin"
    DEACTIVATE_PLUGIN = "deactivate_plugin"
    REGISTER_ENTITY = "register_entity"
    UPDATE_ENTITY = "update_entity"
    LIST_ENTITIES = "list_entities"
    CREATE_ENTITY_GROUP = "create_entity_group"
    UPDATE_ENTITY_GROUP = "update_entity_group"
    READ_ENTITY_GROUP = "read_entity_group"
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
    credential_version: int | None = None
    previous_credential_version: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "occurred_at", timestamp_utc(self.occurred_at))
        current = self.credential_version
        previous = self.previous_credential_version
        if current is not None and (
            type(current) is not int
            or current < 1
            or self.resource_id is None
            or self.action
            not in {
                SecurityAction.REGISTER_CREDENTIAL,
                SecurityAction.VALIDATE_CREDENTIAL,
                SecurityAction.ACTIVATE_CREDENTIAL,
                SecurityAction.DISABLE_CREDENTIAL,
                SecurityAction.REVOKE_CREDENTIAL,
                SecurityAction.ROTATE_CREDENTIAL,
            }
        ):
            raise ValueError("Credential audit events require a valid resource version")
        if previous is not None and (
            type(previous) is not int
            or previous < 1
            or current is None
            or previous >= current
            or self.action is not SecurityAction.ROTATE_CREDENTIAL
            or self.outcome is not AuditOutcome.APPROVED
        ):
            raise ValueError(
                "Previous credential versions require an approved rotation"
            )


class SecurityAuditStore(Protocol):
    async def append(self, event: SecurityAuditEvent) -> None:
        """Persist the event durably or raise if persistence cannot be confirmed."""
        ...


@dataclass(frozen=True, slots=True)
class SecurityAuditCursor:
    occurred_at: datetime
    event_id: UUID

    def __post_init__(self) -> None:
        object.__setattr__(self, "occurred_at", timestamp_utc(self.occurred_at))


@dataclass(frozen=True, slots=True)
class SecurityAuditPage:
    events: tuple[SecurityAuditEvent, ...]
    next_cursor: SecurityAuditCursor | None


class SecurityAuditReader(Protocol):
    async def list_by_correlation(
        self,
        correlation_id: UUID,
        *,
        limit: int,
        after: SecurityAuditCursor | None = None,
    ) -> SecurityAuditPage: ...
