import asyncio
from uuid import UUID, uuid4

import pytest

from extractflowia.application.accounts import (
    DISABLE_ACCOUNT,
    ENABLE_ACCOUNT,
    AccountAdministration,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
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

ACTOR = Principal(uuid4(), PrincipalKind.USER)
ACCOUNT = uuid4()
CORRELATION = uuid4()
DISABLER = Role("fixture-disabler", frozenset({DISABLE_ACCOUNT}))
ENABLER = Role("fixture-enabler", frozenset({ENABLE_ACCOUNT}))


class Grants:
    def __init__(self, *grants: RoleGrant) -> None:
        self.grants = grants

    async def for_principal(self, principal: Principal) -> tuple[RoleGrant, ...]:
        return self.grants


class Accounts:
    def __init__(self) -> None:
        self.calls: list[tuple[UUID, bool, Principal, UUID]] = []

    async def set_active(
        self,
        principal_id: UUID,
        active: bool,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        self.calls.append((principal_id, active, actor, correlation_id))
        return True


class Audit:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.events: list[SecurityAuditEvent] = []

    async def append(self, event: SecurityAuditEvent) -> None:
        if self.fail:
            raise RuntimeError("private storage details")
        self.events.append(event)


@pytest.mark.parametrize(("role", "active"), [(DISABLER, False), (ENABLER, True)])
def test_exact_platform_permission_reaches_transactional_store(
    role: Role, active: bool
) -> None:
    grants = Grants(RoleGrant(ACTOR, role.name, AccessScope(ScopeKind.PLATFORM)))
    store, audit = Accounts(), Audit()
    service = AccountAdministration(
        AuthorizationService((DISABLER, ENABLER), grants), store, audit
    )
    assert asyncio.run(
        service.set_active(ACTOR, ACCOUNT, active, correlation_id=CORRELATION)
    )
    assert store.calls == [(ACCOUNT, active, ACTOR, CORRELATION)]
    assert audit.events == []


@pytest.mark.parametrize("fails", [False, True])
def test_denial_never_mutates_account_even_when_audit_fails(fails: bool) -> None:
    grants = Grants(RoleGrant(ACTOR, DISABLER.name, AccessScope(ScopeKind.PLATFORM)))
    store, audit = Accounts(), Audit(fail=fails)
    service = AccountAdministration(
        AuthorizationService((DISABLER,), grants), store, audit
    )
    with pytest.raises(
        AuthorizationDenied, match="Operation not authorized"
    ) as failure:
        asyncio.run(
            service.set_active(ACTOR, ACCOUNT, True, correlation_id=CORRELATION)
        )
    assert failure.value.__context__ is None
    assert store.calls == []
    if not fails:
        [event] = audit.events
        assert event.action is SecurityAction.ENABLE_ACCOUNT
        assert event.outcome is AuditOutcome.DENIED
        assert (event.actor, event.resource_id, event.correlation_id) == (
            ACTOR,
            ACCOUNT,
            CORRELATION,
        )
