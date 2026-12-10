"""Authorize credential lifecycle operations before accessing metadata or secrets."""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from extractflowia.ports.observability import (
    Component,
    OperationalEventPublisher,
    OperationalEventType,
    OperationContext,
    OperationTelemetry,
    Severity,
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
from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialMetadata,
    CredentialReference,
    SecretAccess,
)
from extractflowia.security.secrets import (
    VALIDATE_CREDENTIAL,
    CredentialMetadataReader,
    SecretManager,
    SecretUnavailable,
    SecretValue,
)

REGISTER_CREDENTIAL = Permission("credential", "register")
VALIDATE_CREDENTIAL_METADATA = Permission("credential", "validate")
ACTIVATE_CREDENTIAL = Permission("credential", "activate")
DISABLE_CREDENTIAL = Permission("credential", "disable")
REVOKE_CREDENTIAL = Permission("credential", "revoke")
ROTATE_CREDENTIAL = Permission("credential", "rotate")

_PERMISSIONS = {
    SecurityAction.REGISTER_CREDENTIAL: REGISTER_CREDENTIAL,
    SecurityAction.VALIDATE_CREDENTIAL: VALIDATE_CREDENTIAL_METADATA,
    SecurityAction.ACTIVATE_CREDENTIAL: ACTIVATE_CREDENTIAL,
    SecurityAction.DISABLE_CREDENTIAL: DISABLE_CREDENTIAL,
    SecurityAction.REVOKE_CREDENTIAL: REVOKE_CREDENTIAL,
    SecurityAction.ROTATE_CREDENTIAL: ROTATE_CREDENTIAL,
}
_PLATFORM = AccessScope(ScopeKind.PLATFORM)


class CredentialAdministrationStore(CredentialMetadataReader, Protocol):
    async def stage(
        self, credential: CredentialMetadata, *, actor: Principal, correlation_id: UUID
    ) -> None: ...

    async def record_validation(
        self,
        expected: CredentialMetadata,
        validated_at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...

    async def activate(
        self,
        expected: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...

    async def disable(
        self,
        expected: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...

    async def revoke(
        self,
        expected: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...

    async def rotate(
        self,
        previous: CredentialMetadata,
        replacement: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool: ...


class CredentialAdministration:
    def __init__(
        self,
        authorization: AuthorizationService,
        store: CredentialAdministrationStore,
        audit: SecurityAuditStore,
        secrets: SecretManager,
        validators: Mapping[
            tuple[CredentialCategory, str], Callable[[SecretValue], Awaitable[bool]]
        ],
        *,
        telemetry: OperationalEventPublisher | None = None,
    ) -> None:
        self._authorization = authorization
        self._store = store
        self._audit = audit
        self._secrets = secrets
        self._validators = dict(validators)
        self._telemetry = telemetry

    async def stage(
        self, actor: Principal, credential: CredentialMetadata, *, correlation_id: UUID
    ) -> None:
        await self._require(
            actor,
            SecurityAction.REGISTER_CREDENTIAL,
            credential.reference,
            correlation_id,
        )
        await self._store.stage(credential, actor=actor, correlation_id=correlation_id)

    async def validate(
        self, actor: Principal, reference: CredentialReference, *, correlation_id: UUID
    ) -> bool:
        """Run a trusted validator and persist its result only if the version is unchanged."""
        await self._require(
            actor, SecurityAction.VALIDATE_CREDENTIAL, reference, correlation_id
        )
        expected = await self._store.get(reference)
        if expected is None:
            return False
        validator = self._validators.get((expected.category, expected.service_id))
        if validator is None:
            raise SecretUnavailable("Credential validation is unavailable")
        access = SecretAccess(
            str(actor.id), VALIDATE_CREDENTIAL, expected.category, expected.service_id
        )
        validated = await self._secrets.validate_staged(reference, access, validator)
        validated_at = validated.validated_at
        if (
            validated_at is None
            or replace(validated, validated_at=expected.validated_at) != expected
        ):
            return False
        return await self._store.record_validation(
            expected, validated_at, actor=actor, correlation_id=correlation_id
        )

    async def activate(
        self, actor: Principal, reference: CredentialReference, *, correlation_id: UUID
    ) -> bool:
        await self._require(
            actor, SecurityAction.ACTIVATE_CREDENTIAL, reference, correlation_id
        )
        expected = await self._store.get(reference)
        if expected is None:
            return False
        activated = await self._store.activate(
            expected, datetime.now(UTC), actor=actor, correlation_id=correlation_id
        )
        if activated and self._telemetry is not None:
            OperationTelemetry(
                OperationContext(correlation_id), self._telemetry
            ).record(
                OperationalEventType.CREDENTIAL_ACTIVATED,
                Severity.INFO,
                Component.SECURITY,
            )
        return activated

    async def disable(
        self, actor: Principal, reference: CredentialReference, *, correlation_id: UUID
    ) -> bool:
        await self._require(
            actor, SecurityAction.DISABLE_CREDENTIAL, reference, correlation_id
        )
        expected = await self._store.get(reference)
        return expected is not None and await self._store.disable(
            expected, datetime.now(UTC), actor=actor, correlation_id=correlation_id
        )

    async def revoke(
        self, actor: Principal, reference: CredentialReference, *, correlation_id: UUID
    ) -> bool:
        await self._require(
            actor, SecurityAction.REVOKE_CREDENTIAL, reference, correlation_id
        )
        expected = await self._store.get(reference)
        return expected is not None and await self._store.revoke(
            expected, datetime.now(UTC), actor=actor, correlation_id=correlation_id
        )

    async def rotate(
        self,
        actor: Principal,
        previous: CredentialReference,
        replacement: CredentialReference,
        *,
        correlation_id: UUID,
    ) -> bool:
        """Switch credential versions and retire the previous local version atomically."""
        await self._require(
            actor, SecurityAction.ROTATE_CREDENTIAL, previous, correlation_id
        )
        current = await self._store.get(previous)
        staged = await self._store.get(replacement)
        if current is None or staged is None:
            return False
        return await self._store.rotate(
            current,
            staged,
            datetime.now(UTC),
            actor=actor,
            correlation_id=correlation_id,
        )

    async def _require(
        self,
        actor: Principal,
        action: SecurityAction,
        reference: CredentialReference,
        correlation_id: UUID,
    ) -> None:
        try:
            await self._authorization.require(actor, _PERMISSIONS[action], _PLATFORM)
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
                    reference.id,
                    credential_version=reference.version,
                )
            )
        except Exception:
            # Audit failure cannot authorize a denied operation.
            pass
        raise AuthorizationDenied("Operation not authorized") from None
