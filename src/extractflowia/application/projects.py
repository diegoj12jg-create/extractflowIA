"""Authorize project creation before saving operational project metadata."""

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
        try:
            await self._authorization.require(actor, CREATE_PROJECT, _PLATFORM)
        except AuthorizationDenied:
            pass
        else:
            return await self._projects.register_project(
                project, actor=actor, correlation_id=correlation_id
            )

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.CREATE_PROJECT,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    project.id,
                )
            )
        except Exception:
            # A failing denial audit cannot grant platform authority.
            pass
        raise AuthorizationDenied("Operation not authorized") from None
