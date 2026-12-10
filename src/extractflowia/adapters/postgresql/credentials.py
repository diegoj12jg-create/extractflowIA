"""Persist credential references and audit changes at the same transaction boundary."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, Select, func, insert, or_, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, async_sessionmaker
from sqlalchemy.sql.dml import Insert, Update

from extractflowia.ports.persistence import (
    PersistenceConstraintViolation,
    PersistenceUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authorization import Principal
from extractflowia.security.credentials import (
    CredentialCategory,
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    CredentialStatus,
    SecretLocator,
)

from .readiness import (
    PostgreSQLReadinessRequirement,
    RequiredTableAccess,
    TablePrivilege,
    check_postgresql_bind_readiness,
)
from .schema import credential_versions, security_audit_events
from .security import security_audit_insert


class PostgreSQLCredentialMetadataStore:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Credential metadata storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    @classmethod
    async def open(
        cls, bind: AsyncEngine | AsyncConnection, *, schema: str, revision: str
    ) -> "PostgreSQLCredentialMetadataStore":
        store = cls(bind)
        await check_postgresql_bind_readiness(
            bind,
            PostgreSQLReadinessRequirement(
                schema,
                revision,
                (
                    RequiredTableAccess(
                        credential_versions.name,
                        frozenset(
                            {
                                TablePrivilege.SELECT,
                                TablePrivilege.INSERT,
                                TablePrivilege.UPDATE,
                            }
                        ),
                    ),
                    RequiredTableAccess(
                        security_audit_events.name, frozenset({TablePrivilege.INSERT})
                    ),
                ),
            ),
        )
        return store

    async def get(self, reference: CredentialReference) -> CredentialMetadata | None:
        columns = credential_versions.c
        return await self._read(
            select(credential_versions).where(
                columns.credential_id == reference.id,
                columns.version == reference.version,
            )
        )

    async def get_active(
        self, credential_id: CredentialId
    ) -> CredentialMetadata | None:
        """Find the current version, failing closed when more than one is usable."""
        columns = credential_versions.c
        return await self._read(
            select(credential_versions)
            .where(
                columns.credential_id == credential_id,
                columns.status == CredentialStatus.ACTIVE.value,
                columns.revoked_at.is_(None),
                or_(
                    columns.expires_at.is_(None),
                    columns.expires_at > func.statement_timestamp(),
                ),
            )
            .limit(2)
        )

    async def _read(
        self, query: Select[tuple[object, ...]]
    ) -> CredentialMetadata | None:
        try:
            async with self._sessions.begin() as session:
                result = await session.execute(query)
                row = result.mappings().one_or_none()
                return _metadata(row) if row is not None else None
        except (SQLAlchemyError, ValueError, TypeError):
            raise PersistenceUnavailable(
                "Credential metadata could not be read"
            ) from None

    async def stage(
        self, credential: CredentialMetadata, *, actor: Principal, correlation_id: UUID
    ) -> None:
        registered_at = credential.registered_at
        if (
            credential.status is not CredentialStatus.STAGED
            or registered_at is None
            or credential.validated_at is not None
            or credential.revoked_at is not None
            or (
                credential.expires_at is not None
                and credential.expires_at <= registered_at
            )
        ):
            raise ValueError(
                "Credential registration requires an unvalidated staged version"
            )
        try:
            async with self._sessions.begin() as session:
                await session.execute(
                    insert(credential_versions).values(
                        credential_id=credential.reference.id,
                        version=credential.reference.version,
                        category=credential.category.value,
                        service_id=credential.service_id,
                        provider=credential.locator.provider,
                        locator_key=credential.locator.key,
                        status=credential.status.value,
                        registered_at=registered_at,
                        expires_at=credential.expires_at,
                    )
                )
                await session.execute(
                    _audit(
                        credential.reference,
                        SecurityAction.REGISTER_CREDENTIAL,
                        actor,
                        correlation_id,
                        registered_at,
                    )
                )
        except IntegrityError:
            raise PersistenceConstraintViolation(
                "Credential registration was rejected"
            ) from None
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Credential registration could not complete"
            ) from None

    async def record_validation(
        self,
        expected: CredentialMetadata,
        validated_at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        return await self._transition(
            expected,
            expected.record_validation(validated_at),
            SecurityAction.VALIDATE_CREDENTIAL,
            actor,
            correlation_id,
            validated_at,
        )

    async def activate(
        self,
        expected: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        return await self._transition(
            expected,
            expected.activate(at),
            SecurityAction.ACTIVATE_CREDENTIAL,
            actor,
            correlation_id,
            at,
        )

    async def disable(
        self,
        expected: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        replacement = expected.disable()
        if replacement is expected:
            return False
        return await self._transition(
            expected,
            replacement,
            SecurityAction.DISABLE_CREDENTIAL,
            actor,
            correlation_id,
            at,
        )

    async def revoke(
        self,
        expected: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        replacement = expected.revoke(at)
        if replacement is expected:
            return False
        return await self._transition(
            expected,
            replacement,
            SecurityAction.REVOKE_CREDENTIAL,
            actor,
            correlation_id,
            at,
        )

    async def rotate(
        self,
        previous: CredentialMetadata,
        replacement: CredentialMetadata,
        at: datetime,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        if (
            previous.reference.id != replacement.reference.id
            or previous.reference.version >= replacement.reference.version
            or previous.category is not replacement.category
            or previous.service_id != replacement.service_id
        ):
            raise ValueError(
                "Credential rotation requires a newer version of the same service credential"
            )
        if (
            previous.status is not CredentialStatus.ACTIVE
            or previous.revoked_at is not None
        ):
            return False
        active = replacement.activate(at)
        revoked = previous.revoke(at)
        try:
            async with self._sessions.begin() as session:
                retired = await session.scalar(
                    self._transition_statement(
                        previous, revoked, require_unexpired=False
                    )
                )
                if retired is None:
                    return False
                activated = await session.scalar(
                    self._transition_statement(
                        replacement, active, require_unexpired=True
                    )
                )
                if activated is None:
                    raise _StaleRotation
                await session.execute(
                    _audit(
                        replacement.reference,
                        SecurityAction.ROTATE_CREDENTIAL,
                        actor,
                        correlation_id,
                        at,
                        previous_version=previous.reference.version,
                    )
                )
                return True
        except _StaleRotation:
            return False
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Credential rotation could not complete"
            ) from None

    async def _transition(
        self,
        expected: CredentialMetadata,
        replacement: CredentialMetadata,
        action: SecurityAction,
        actor: Principal,
        correlation_id: UUID,
        at: datetime,
    ) -> bool:
        statement = self._transition_statement(
            expected,
            replacement,
            require_unexpired=action
            in {
                SecurityAction.VALIDATE_CREDENTIAL,
                SecurityAction.ACTIVATE_CREDENTIAL,
            },
        )
        try:
            async with self._sessions.begin() as session:
                changed = await session.scalar(statement)
                if changed is None:
                    return False
                await session.execute(
                    _audit(expected.reference, action, actor, correlation_id, at)
                )
                return True
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Credential transition could not complete"
            ) from None

    @staticmethod
    def _transition_statement(
        expected: CredentialMetadata,
        replacement: CredentialMetadata,
        *,
        require_unexpired: bool,
    ) -> Update:
        columns = credential_versions.c
        query = update(credential_versions).where(
            columns.credential_id == expected.reference.id,
            columns.version == expected.reference.version,
            columns.category == expected.category.value,
            columns.service_id == expected.service_id,
            columns.provider == expected.locator.provider,
            columns.locator_key == expected.locator.key,
            columns.status == expected.status.value,
            columns.registered_at.is_not_distinct_from(expected.registered_at),
            columns.validated_at.is_not_distinct_from(expected.validated_at),
            columns.expires_at.is_not_distinct_from(expected.expires_at),
            columns.revoked_at.is_not_distinct_from(expected.revoked_at),
        )
        if require_unexpired:
            query = query.where(
                or_(
                    columns.expires_at.is_(None),
                    columns.expires_at > func.statement_timestamp(),
                )
            )
        return query.values(
            status=replacement.status.value,
            validated_at=replacement.validated_at,
            revoked_at=replacement.revoked_at,
        ).returning(columns.credential_id)


class _StaleRotation(Exception):
    """Roll back retirement when the staged version changed concurrently."""


def _metadata(row: RowMapping) -> CredentialMetadata:
    return CredentialMetadata(
        CredentialReference(CredentialId(row["credential_id"]), row["version"]),
        CredentialCategory(row["category"]),
        row["service_id"],
        SecretLocator(row["provider"], row["locator_key"]),
        expires_at=row["expires_at"],
        revoked_at=row["revoked_at"],
        status=CredentialStatus(row["status"]),
        registered_at=row["registered_at"],
        validated_at=row["validated_at"],
    )


def _audit(
    reference: CredentialReference,
    action: SecurityAction,
    actor: Principal,
    correlation_id: UUID,
    at: datetime,
    *,
    previous_version: int | None = None,
) -> Insert:
    return security_audit_insert(
        SecurityAuditEvent(
            uuid4(),
            at,
            action,
            AuditOutcome.APPROVED,
            correlation_id,
            actor,
            reference.id,
            credential_version=reference.version,
            previous_credential_version=previous_version,
        )
    )
