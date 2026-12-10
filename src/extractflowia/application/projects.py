"""Authorize project creation before saving operational project metadata."""

from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID, uuid4

from extractflowia.domain.entities import Project
from extractflowia.ports.persistence import ProjectRegistrationStore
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

CREATE_PROJECT = Permission("project", "create")
UPDATE_PROJECT = Permission("project", "update")
_PLATFORM = AccessScope(ScopeKind.PLATFORM)


class ProjectAdministration:
    def __init__(
        self,
        authorization: AuthorizationService,
        projects: ProjectRegistrationStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._projects = projects
        self._audit = audit

    async def create(
        self, actor: Principal, project: Project, *, correlation_id: UUID
    ) -> bool:
        """Create a project under an explicit platform permission."""
        await self._require(
            actor,
            CREATE_PROJECT,
            _PLATFORM,
            SecurityAction.CREATE_PROJECT,
            project,
            correlation_id,
        )
        return await self._projects.register_project(
            project, actor=actor, correlation_id=correlation_id
        )

    async def edit(
        self,
        actor: Principal,
        expected: Project,
        *,
        name: str,
        description: str,
        correlation_id: UUID,
    ) -> bool:
        await self._require(
            actor,
            UPDATE_PROJECT,
            AccessScope(ScopeKind.PROJECT, expected.id),
            SecurityAction.UPDATE_PROJECT,
            expected,
            correlation_id,
        )
        replacement = replace(expected, name=name, description=description)
        return await self._projects.update_project(
            expected, replacement, actor=actor, correlation_id=correlation_id
        )

    async def _require(
        self,
        actor: Principal,
        permission: Permission,
        scope: AccessScope,
        action: SecurityAction,
        project: Project,
        correlation_id: UUID,
    ) -> None:
        try:
            await self._authorization.require(actor, permission, scope)
        except AuthorizationDenied:
            pass
        else:
            return

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    action,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    project.id,
                )
            )
        except Exception:
            # A failing denial audit cannot grant authority.
            pass
        raise AuthorizationDenied("Operation not authorized") from None
