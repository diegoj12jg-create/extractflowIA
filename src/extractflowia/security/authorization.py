"""Backend authorization for explicit roles, operations and resource scopes."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from extractflowia.domain.identity import ProjectId


class PrincipalKind(StrEnum):
    USER = "user"
    SERVICE = "service"


@dataclass(frozen=True, slots=True)
class Principal:
    """An identity established by a trusted authentication boundary."""

    id: UUID
    kind: PrincipalKind

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not isinstance(self.kind, PrincipalKind):
            raise ValueError("Invalid principal identity")


class ScopeKind(StrEnum):
    PLATFORM = "platform"
    PROJECT = "project"


@dataclass(frozen=True, slots=True)
class AccessScope:
    """An exact authorization scope, independent of role membership."""

    kind: ScopeKind
    project_id: ProjectId | None = None

    def __post_init__(self) -> None:
        if self.kind is ScopeKind.PLATFORM and self.project_id is None:
            return
        if self.kind is ScopeKind.PROJECT and isinstance(self.project_id, UUID):
            return
        raise ValueError("Invalid authorization scope")


@dataclass(frozen=True, slots=True)
class Permission:
    resource: str
    operation: str

    def __post_init__(self) -> None:
        for name in (self.resource, self.operation):
            if not name or name != name.strip() or "*" in name:
                raise ValueError(
                    "Permissions require explicit resource and operation names"
                )


@dataclass(frozen=True, slots=True)
class Role:
    name: str
    permissions: frozenset[Permission]

    def __post_init__(self) -> None:
        if not self.name or self.name != self.name.strip():
            raise ValueError("Roles require a stable name")
        object.__setattr__(self, "permissions", frozenset(self.permissions))


@dataclass(frozen=True, slots=True)
class RoleGrant:
    principal: Principal
    role_name: str
    scope: AccessScope


class AuthorizationDenied(PermissionError):
    """No applicable grant authorizes the operation."""


class RoleGrantReader(Protocol):
    async def for_principal(self, principal: Principal) -> Sequence[RoleGrant]: ...


class AuthorizationService:
    """Evaluate current backend grants without inferring cross-scope authority."""

    def __init__(self, roles: Sequence[Role], grants: RoleGrantReader) -> None:
        self._roles = {role.name: role for role in roles}
        if len(self._roles) != len(roles):
            raise ValueError("Duplicate authorization role name")
        self._grants = grants

    async def require(
        self, principal: Principal, permission: Permission, scope: AccessScope
    ) -> None:
        try:
            grants = await self._grants.for_principal(principal)
            for grant in grants:
                if grant.principal != principal or grant.scope != scope:
                    continue
                role = self._roles.get(grant.role_name)
                if role is not None and permission in role.permissions:
                    return
        except Exception:
            # Grant store failures must deny access without exposing internal diagnostics.
            pass
        raise AuthorizationDenied("Operation not authorized")
