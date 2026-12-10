"""Authorize assignment and revocation of individual roles in their exact scope."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
    SecurityAuditStore,
)
from extractflowia.security.authorization import (
    AuthorizationDenied,
    AuthorizationService,
    Permission,
    Principal,
    RoleGrant,
)


class RoleChange(StrEnum):
    GRANT = "grant"
    REVOKE = "revoke"


def role_change_permission(role_name: str, change: RoleChange) -> Permission:
    if not role_name or role_name != role_name.strip():
        raise ValueError("Role changes require an explicit role name")
    return Permission(f"role_grant.{role_name}", change.value)


class RoleGrantWriter(Protocol):
    async def grant(
        self, grant: RoleGrant, *, actor: Principal, correlation_id: UUID
    ) -> bool: ...
    async def revoke(
        self, grant: RoleGrant, *, actor: Principal, correlation_id: UUID
    ) -> bool: ...


class RoleAdministration:
    """Apply only delegations named in the configured role catalog."""

    def __init__(
        self,
        authorization: AuthorizationService,
        grants: RoleGrantWriter,
        audit: SecurityAuditStore,
        role_names: frozenset[str],
    ) -> None:
        self._authorization = authorization
        self._grants = grants
        self._audit = audit
        self._role_names = role_names

    async def change(
        self,
        actor: Principal,
        grant: RoleGrant,
        operation: RoleChange,
        *,
        correlation_id: UUID,
    ) -> bool:
        if not isinstance(operation, RoleChange):
            raise ValueError("Invalid role grant operation")
        if grant.role_name in self._role_names:
            try:
                await self._authorization.require(
                    actor,
                    role_change_permission(grant.role_name, operation),
                    grant.scope,
                )
            except AuthorizationDenied:
                pass
            else:
                writer = (
                    self._grants.grant
                    if operation is RoleChange.GRANT
                    else self._grants.revoke
                )
                return await writer(grant, actor=actor, correlation_id=correlation_id)

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.GRANT_ROLE
                    if operation is RoleChange.GRANT
                    else SecurityAction.REVOKE_ROLE,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                )
            )
        except Exception:
            # An unavailable audit store cannot turn a denial into an authorized change.
            pass
        raise AuthorizationDenied("Operation not authorized")
