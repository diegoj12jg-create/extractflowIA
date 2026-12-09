import asyncio
from uuid import uuid4

import pytest

from extractflowia.domain.identity import ProjectId
from extractflowia.security.authorization import (
    AccessScope,
    AuthorizationDenied,
    AuthorizationService,
    Permission,
    Principal,
    PrincipalKind,
    Role,
    RoleGrant,
    ScopeKind,
)

USER = Principal(uuid4(), PrincipalKind.USER)
WORKER = Principal(USER.id, PrincipalKind.SERVICE)
PROJECT = AccessScope(ScopeKind.PROJECT, ProjectId(uuid4()))
OTHER_PROJECT = AccessScope(ScopeKind.PROJECT, ProjectId(uuid4()))
PLATFORM = AccessScope(ScopeKind.PLATFORM)
READ = Permission("execution", "read")
CONTROL = Permission("execution", "cancel")
BUDGET = Permission("budget", "extend")
VIEWER = Role("execution-reader", frozenset({READ}))
OPERATOR = Role("execution-operator", frozenset({READ, CONTROL}))


class Grants:
    def __init__(self, *records: RoleGrant, fail: bool = False) -> None:
        self.records = records
        self.fail = fail

    async def for_principal(self, principal: Principal) -> tuple[RoleGrant, ...]:
        if self.fail:
            raise RuntimeError("sensitive fixture")
        return self.records


def test_current_grants_allow_explicit_operations_and_deny_after_removal() -> None:
    grants = Grants(RoleGrant(USER, OPERATOR.name, PROJECT))
    service = AuthorizationService((VIEWER, OPERATOR), grants)
    asyncio.run(service.require(USER, READ, PROJECT))
    asyncio.run(service.require(USER, CONTROL, PROJECT))

    grants.records = ()
    with pytest.raises(AuthorizationDenied):
        asyncio.run(service.require(USER, CONTROL, PROJECT))


@pytest.mark.parametrize(
    ("principal", "permission", "scope"),
    [
        (Principal(uuid4(), PrincipalKind.USER), READ, PROJECT),
        (WORKER, READ, PROJECT),
        (USER, READ, OTHER_PROJECT),
        (USER, READ, PLATFORM),
        (USER, CONTROL, PROJECT),
        (USER, BUDGET, PROJECT),
    ],
)
def test_project_read_grant_does_not_authorize_other_identities_or_operations(
    principal: Principal, permission: Permission, scope: AccessScope
) -> None:
    # The reader intentionally returns all records, exercising the service's final check.
    service = AuthorizationService(
        (VIEWER,), Grants(RoleGrant(USER, VIEWER.name, PROJECT))
    )
    with pytest.raises(AuthorizationDenied):
        asyncio.run(service.require(principal, permission, scope))


def test_platform_operation_does_not_grant_implicit_project_access() -> None:
    role = Role("budget-operator", frozenset({BUDGET}))
    service = AuthorizationService(
        (role,), Grants(RoleGrant(USER, role.name, PLATFORM))
    )

    asyncio.run(service.require(USER, BUDGET, PLATFORM))
    with pytest.raises(AuthorizationDenied):
        asyncio.run(service.require(USER, BUDGET, PROJECT))


def test_unknown_roles_and_grant_store_failures_deny_access() -> None:
    unknown = AuthorizationService(
        (VIEWER,), Grants(RoleGrant(USER, "unconfigured", PROJECT))
    )
    broken = AuthorizationService((VIEWER,), Grants(fail=True))

    for service in (unknown, broken):
        with pytest.raises(
            AuthorizationDenied, match="Operation not authorized"
        ) as error:
            asyncio.run(service.require(USER, READ, PROJECT))
        assert error.value.__context__ is None


def test_wildcard_permissions_ambiguous_scopes_and_duplicate_roles_are_rejected() -> (
    None
):
    with pytest.raises(ValueError, match="explicit"):
        Permission("execution", "*")
    with pytest.raises(ValueError, match="scope"):
        AccessScope(ScopeKind.PROJECT)
    with pytest.raises(ValueError, match="scope"):
        AccessScope(ScopeKind.PLATFORM, ProjectId(uuid4()))
    with pytest.raises(ValueError, match="Duplicate"):
        AuthorizationService((VIEWER, VIEWER), Grants())
