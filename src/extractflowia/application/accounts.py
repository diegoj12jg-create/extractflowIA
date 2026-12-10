"""Authorize account administration before changing persistent account state."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
    SecurityAuditStore,
)
from extractflowia.security.authorization import (
    AccessScope,
    AuthorizationDenied,
    AuthorizationService,
    Permission,
    Principal,
    ScopeKind,
)

ENABLE_ACCOUNT = Permission("account", "enable")
DISABLE_ACCOUNT = Permission("account", "disable")
_PLATFORM_SCOPE = AccessScope(ScopeKind.PLATFORM)


class AccountStatusStore(Protocol):
    async def set_active(
        self,
        principal_id: UUID,
        active: bool,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        """Change account status, revoke sessions when disabling, and audit atomically."""
        ...


class AccountAdministration:
    def __init__(
        self,
        authorization: AuthorizationService,
        accounts: AccountStatusStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._accounts = accounts
        self._audit = audit

    async def set_active(
        self, actor: Principal, account_id: UUID, active: bool, *, correlation_id: UUID
    ) -> bool:
        """Use an authenticated actor supplied by a trusted application boundary."""
        if type(active) is not bool:
            raise ValueError("Account status must be a boolean")
        permission = ENABLE_ACCOUNT if active else DISABLE_ACCOUNT
        try:
            await self._authorization.require(actor, permission, _PLATFORM_SCOPE)
        except AuthorizationDenied:
            pass
        else:
            return await self._accounts.set_active(
                account_id, active, actor=actor, correlation_id=correlation_id
            )

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.ENABLE_ACCOUNT
                    if active
                    else SecurityAction.DISABLE_ACCOUNT,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    account_id,
                )
            )
        except Exception:
            # If audit is unavailable, the operation must still remain denied.
            pass
        raise AuthorizationDenied("Operation not authorized")
