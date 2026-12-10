"""Authorize project-scoped entity group operations."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from extractflowia.domain.entities import EntityGroup
from extractflowia.domain.identity import EntityGroupId, EntityId, ProjectId
from extractflowia.ports.persistence import EntityGroupStore, EntityPage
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

from .entity_directory import LIST_ENTITIES

CREATE_ENTITY_GROUP = Permission("entity_group", "create")
UPDATE_ENTITY_GROUP = Permission("entity_group", "update")
READ_ENTITY_GROUP = Permission("entity_group", "read")


class EntityGroupAdministration:
    def __init__(
        self,
        authorization: AuthorizationService,
        groups: EntityGroupStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._groups = groups
        self._audit = audit

    async def create(
        self, actor: Principal, group: EntityGroup, *, correlation_id: UUID
    ) -> bool:
        await self._require(
            actor,
            CREATE_ENTITY_GROUP,
            group.project_id,
            group.id,
            SecurityAction.CREATE_ENTITY_GROUP,
            correlation_id,
        )
        return await self._groups.create(
            group, actor=actor, correlation_id=correlation_id
        )

    async def update(
        self,
        actor: Principal,
        expected: EntityGroup,
        replacement: EntityGroup,
        *,
        correlation_id: UUID,
    ) -> bool:
        await self._require(
            actor,
            UPDATE_ENTITY_GROUP,
            expected.project_id,
            expected.id,
            SecurityAction.UPDATE_ENTITY_GROUP,
            correlation_id,
        )
        return await self._groups.update(
            expected, replacement, actor=actor, correlation_id=correlation_id
        )

    async def get(
        self,
        actor: Principal,
        project_id: ProjectId,
        group_id: EntityGroupId,
        *,
        correlation_id: UUID,
    ) -> EntityGroup | None:
        await self._require(
            actor,
            READ_ENTITY_GROUP,
            project_id,
            group_id,
            SecurityAction.READ_ENTITY_GROUP,
            correlation_id,
        )
        return await self._groups.get(project_id, group_id)

    async def list_members(
        self,
        actor: Principal,
        project_id: ProjectId,
        group_id: EntityGroupId,
        *,
        correlation_id: UUID,
        limit: int,
        after: EntityId | None = None,
    ) -> EntityPage:
        for permission in (READ_ENTITY_GROUP, LIST_ENTITIES):
            await self._require(
                actor,
                permission,
                project_id,
                group_id,
                SecurityAction.READ_ENTITY_GROUP,
                correlation_id,
            )
        return await self._groups.list_members(
            project_id, group_id, limit=limit, after=after
        )

    async def _require(
        self,
        actor: Principal,
        permission: Permission,
        project_id: ProjectId,
        group_id: EntityGroupId,
        action: SecurityAction,
        correlation_id: UUID,
    ) -> None:
        try:
            await self._authorization.require(
                actor, permission, AccessScope(ScopeKind.PROJECT, project_id)
            )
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
                    group_id,
                )
            )
        except Exception:
            # An unavailable denial audit cannot authorize access.
            pass
        raise AuthorizationDenied("Operation not authorized") from None
