import asyncio
from dataclasses import replace
from uuid import UUID, uuid4

import pytest

from extractflowia.application.roles import (
    RoleAdministration,
    RoleChange,
    role_change_permission,
)
from extractflowia.domain.identity import ProjectId
from extractflowia.security.audit import AuditOutcome, SecurityAuditEvent
from extractflowia.security.authorization import (
    AccessScope,
    AuthorizationDenied,
    AuthorizationService,
    Principal,
    PrincipalKind,
    Role,
    RoleGrant,
    ScopeKind,
)

ADMIN = Principal(uuid4(), PrincipalKind.USER)
WORKER = Principal(uuid4(), PrincipalKind.SERVICE)
PROJECT = AccessScope(ScopeKind.PROJECT, ProjectId(uuid4()))
PLATFORM = AccessScope(ScopeKind.PLATFORM)
TARGET = RoleGrant(WORKER, "reader", PROJECT)
CORRELATION = uuid4()


class Grants:
    def __init__(self, operation: RoleChange, scope: AccessScope) -> None:
        self.role = Role(
            "fixture-delegator",
            frozenset({role_change_permission(TARGET.role_name, operation)}),
        )
        self.record = RoleGrant(ADMIN, self.role.name, scope)
        self.changes: list[tuple[RoleChange, RoleGrant, Principal, UUID]] = []

    async def for_principal(self, principal: Principal) -> tuple[RoleGrant, ...]:
        return (self.record,)

    async def grant(
        self, grant: RoleGrant, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        self.changes.append((RoleChange.GRANT, grant, actor, correlation_id))
        return True

    async def revoke(
        self, grant: RoleGrant, *, actor: Principal, correlation_id: UUID
    ) -> bool:
        self.changes.append((RoleChange.REVOKE, grant, actor, correlation_id))
        return True


class Audit:
    def __init__(self, fails: bool = False) -> None:
        self.fails = fails
        self.events: list[SecurityAuditEvent] = []

    async def append(self, event: SecurityAuditEvent) -> None:
        if self.fails:
            raise RuntimeError("fixture audit unavailable")
        self.events.append(event)


@pytest.mark.parametrize("operation", list(RoleChange))
def test_exact_delegation_reaches_the_corresponding_store_operation(
    operation: RoleChange,
) -> None:
    grants, audit = Grants(operation, PROJECT), Audit()
    service = RoleAdministration(
        AuthorizationService((grants.role,), grants),
        grants,
        audit,
        frozenset({"reader"}),
    )
    assert asyncio.run(
        service.change(ADMIN, TARGET, operation, correlation_id=CORRELATION)
    )
    assert grants.changes == [(operation, TARGET, ADMIN, CORRELATION)]
    assert not audit.events


@pytest.mark.parametrize(
    ("target", "operation", "known_roles"),
    [
        (TARGET, RoleChange.REVOKE, frozenset({"reader"})),
        (replace(TARGET, scope=PLATFORM), RoleChange.GRANT, frozenset({"reader"})),
        (
            replace(TARGET, role_name="writer"),
            RoleChange.GRANT,
            frozenset({"reader", "writer"}),
        ),
        (TARGET, RoleChange.GRANT, frozenset({"writer"})),
    ],
)
def test_denied_delegations_are_audited_without_changes(
    target: RoleGrant, operation: RoleChange, known_roles: frozenset[str]
) -> None:
    grants, audit = Grants(RoleChange.GRANT, PROJECT), Audit()
    service = RoleAdministration(
        AuthorizationService((grants.role,), grants), grants, audit, known_roles
    )
    with pytest.raises(AuthorizationDenied):
        asyncio.run(
            service.change(ADMIN, target, operation, correlation_id=CORRELATION)
        )
    assert grants.changes == []
    [event] = audit.events
    assert event.outcome is AuditOutcome.DENIED
    assert event.actor == ADMIN and event.correlation_id == CORRELATION


def test_audit_failure_cannot_enable_an_unauthorized_role_change() -> None:
    grants, audit = Grants(RoleChange.GRANT, PROJECT), Audit(fails=True)
    service = RoleAdministration(
        AuthorizationService((grants.role,), grants),
        grants,
        audit,
        frozenset({"reader"}),
    )
    with pytest.raises(AuthorizationDenied) as failure:
        asyncio.run(
            service.change(ADMIN, TARGET, RoleChange.REVOKE, correlation_id=CORRELATION)
        )
    assert failure.value.__context__ is None
    assert not grants.changes
