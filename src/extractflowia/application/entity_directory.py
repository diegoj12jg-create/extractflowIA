"""Browse entities under exact project authorization."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from extractflowia.domain.identity import EntityId, ProjectId
from extractflowia.ports.persistence import EntityPage, ProjectPersistence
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

LIST_ENTITIES = Permission("entity", "list")


class EntityDirectory:
    def __init__(
        self,
        authorization: AuthorizationService,
        persistence: ProjectPersistence,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._persistence = persistence
        self._audit = audit

    async def list_by_project(
        self,
        actor: Principal,
        project_id: ProjectId,
        *,
        correlation_id: UUID,
        limit: int,
        after: EntityId | None = None,
    ) -> EntityPage:
        try:
            await self._authorization.require(
                actor, LIST_ENTITIES, AccessScope(ScopeKind.PROJECT, project_id)
            )
        except AuthorizationDenied:
            pass
        else:
            async with self._persistence.transaction() as work:
                return await work.entities.list_by_project(
                    project_id, limit=limit, after=after
                )

        try:
            await self._audit.append(
                SecurityAuditEvent(
                    uuid4(),
                    datetime.now(UTC),
                    SecurityAction.LIST_ENTITIES,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    project_id,
                )
            )
        except Exception:
            # A failing audit cannot grant access.
            pass
        raise AuthorizationDenied("Operation not authorized") from None
