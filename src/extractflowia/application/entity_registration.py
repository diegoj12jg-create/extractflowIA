"""Confirm a validated entity preview under project-scoped authorization."""

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from uuid import UUID, uuid4, uuid5

from extractflowia.domain.entities import Entity
from extractflowia.domain.identity import EntityId, ProjectId
from extractflowia.ports.persistence import (
    EntityRegistrationOutcome,
    EntityRegistrationStore,
)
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

from .entity_import import EntityImportPreview, EntityImportProblem, InvalidEntityImport

REGISTER_ENTITY = Permission("entity", "register")
UPDATE_ENTITY = Permission("entity", "update")


@dataclass(frozen=True, slots=True)
class EntityRegistrationResult:
    row_number: int
    outcome: EntityRegistrationOutcome
    entity_id: EntityId | None


@dataclass(frozen=True, slots=True)
class EntityRegistrationReport:
    rows: tuple[EntityRegistrationResult, ...]
    problems: tuple[EntityImportProblem, ...]


class EntityImportConfirmation:
    def __init__(
        self,
        authorization: AuthorizationService,
        entities: EntityRegistrationStore,
        audit: SecurityAuditStore,
    ) -> None:
        self._authorization = authorization
        self._entities = entities
        self._audit = audit

    async def confirm(
        self,
        actor: Principal,
        project_id: ProjectId,
        preview: EntityImportPreview,
        *,
        registration_id: UUID,
        correlation_id: UUID,
        selected_rows: frozenset[int] | None = None,
    ) -> EntityRegistrationReport:
        """Use the same registration ID when retrying a confirmed preview."""
        await self._require(actor, project_id, correlation_id)
        if selected_rows is not None:
            preview = preview.select(selected_rows)
        row_numbers = [item.row_number for item in preview.candidates]
        row_numbers.extend(item.row_number for item in preview.problems)
        if any(type(number) is not int or number < 1 for number in row_numbers) or (
            len(set(row_numbers)) != len(row_numbers)
        ):
            raise InvalidEntityImport(
                "A confirmed preview requires unique positive row numbers"
            )
        now = datetime.now(UTC)
        rows: list[EntityRegistrationResult] = []
        for candidate in preview.candidates:
            draft = candidate.draft
            entity_id = EntityId(
                uuid5(registration_id, f"{project_id}:{candidate.row_number}")
            )
            entity = Entity(
                entity_id,
                project_id,
                draft.name,
                draft.entity_type,
                now,
                now,
                external_ids=draft.external_ids,
            )
            outcome = await self._entities.register(
                entity, actor=actor, correlation_id=correlation_id
            )
            rows.append(
                EntityRegistrationResult(
                    candidate.row_number,
                    outcome,
                    entity_id
                    if outcome is not EntityRegistrationOutcome.CONFLICT
                    else None,
                )
            )
        return EntityRegistrationReport(tuple(rows), preview.problems)

    async def register_manual(
        self, actor: Principal, entity: Entity, *, correlation_id: UUID
    ) -> EntityRegistrationOutcome:
        """Register one manually entered entity using its stable internal ID."""
        await self._require(actor, entity.project_id, correlation_id)
        return await self._entities.register(
            entity, actor=actor, correlation_id=correlation_id
        )

    async def edit_manual(
        self,
        actor: Principal,
        expected: Entity,
        *,
        name: str,
        entity_type: str,
        aliases: tuple[str, ...],
        correlation_id: UUID,
    ) -> bool:
        await self._require(
            actor,
            expected.project_id,
            correlation_id,
            permission=UPDATE_ENTITY,
            action=SecurityAction.UPDATE_ENTITY,
        )
        replacement = replace(
            expected, name=name, entity_type=entity_type, aliases=aliases
        )
        return await self._entities.update_entity(
            expected, replacement, actor=actor, correlation_id=correlation_id
        )

    async def _require(
        self,
        actor: Principal,
        project_id: ProjectId,
        correlation_id: UUID,
        *,
        permission: Permission = REGISTER_ENTITY,
        action: SecurityAction = SecurityAction.REGISTER_ENTITY,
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
                    project_id,
                )
            )
        except Exception:
            # A failed denial audit cannot grant the operation.
            pass
        raise AuthorizationDenied("Operation not authorized") from None
