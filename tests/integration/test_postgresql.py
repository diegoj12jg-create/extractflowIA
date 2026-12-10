"""Opt-in round trip against a dedicated loopback PostgreSQL test database."""

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from functools import partial
from hashlib import sha256
from io import BytesIO
from os import getenv
from pathlib import Path
from traceback import format_exception
from unittest.mock import patch
from uuid import UUID, uuid4

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import func, insert, inspect, select, text, update
from sqlalchemy.engine import URL, Connection, ScalarResult, make_url
from sqlalchemy.exc import IntegrityError, ProgrammingError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from extractflowia.adapters.csv_entity_import import preview_entity_csv
from extractflowia.adapters.environment_secrets import (
    ENVIRONMENT_PROVIDER,
    EnvironmentSecretProvider,
)
from extractflowia.adapters.extraction_profile_document import (
    ExtractionProfileDocuments,
    export_extraction_profile,
)
from extractflowia.adapters.local_artifacts import LocalArtifactStore
from extractflowia.adapters.plugin_directory import LocalPluginDirectories
from extractflowia.adapters.plugin_manifest_input import export_plugin_manifest
from extractflowia.adapters.postgresql.artifact_retention import (
    PostgreSQLArtifactRetention,
)
from extractflowia.adapters.postgresql.artifacts import PostgreSQLArtifactCatalog
from extractflowia.adapters.postgresql.audit import PostgreSQLSecurityAuditReader
from extractflowia.adapters.postgresql.bootstrap import open_postgresql_research_storage
from extractflowia.adapters.postgresql.configuration_runtime import (
    StartupPluginDiscovery,
    open_postgresql_configuration_runtime,
)
from extractflowia.adapters.postgresql.configuration_storage import (
    open_postgresql_configuration_storage,
)
from extractflowia.adapters.postgresql.connection import (
    PostgreSQLTransport,
    PostgreSQLVersionRange,
    check_postgresql_health,
    create_postgresql_engine,
)
from extractflowia.adapters.postgresql.credentials import (
    PostgreSQLCredentialMetadataStore,
)
from extractflowia.adapters.postgresql.entity_groups import PostgreSQLEntityGroups
from extractflowia.adapters.postgresql.extraction_profiles import (
    PostgreSQLExtractionProfiles,
)
from extractflowia.adapters.postgresql.login import (
    LoginAttemptLimits,
    PostgreSQLLoginStore,
)
from extractflowia.adapters.postgresql.plugin_catalog import PostgreSQLPluginCatalog
from extractflowia.adapters.postgresql.profile_input import (
    ProfileInputFormat,
    read_postgresql_profile,
)
from extractflowia.adapters.postgresql.projects import (
    PostgreSQLEntityRegistration,
    PostgreSQLProjectPersistence,
    PostgreSQLProjectRegistration,
)
from extractflowia.adapters.postgresql.readiness import (
    PostgreSQLNotReady,
    PostgreSQLReadinessRequirement,
    ReadinessIssue,
    RequiredTableAccess,
    StorageHealthStatus,
    TablePrivilege,
    check_postgresql_bind_readiness,
    diagnose_postgresql_storage,
    require_postgresql_readiness,
)
from extractflowia.adapters.postgresql.roles import PostgreSQLRoleGrantStore
from extractflowia.adapters.postgresql.schema import (
    artifact_purges,
    artifact_records,
    entity_external_identities,
    login_attempts,
    role_grants,
    security_audit_events,
)
from extractflowia.adapters.postgresql.schema import (
    entities as entity_table,
)
from extractflowia.adapters.postgresql.security import PostgreSQLSecurityStore
from extractflowia.adapters.postgresql.variable_results import (
    PostgreSQLVariableResultRepository,
)
from extractflowia.adapters.variable_definition_input import DefinitionInputFormat
from extractflowia.application.accounts import (
    DISABLE_ACCOUNT,
    ENABLE_ACCOUNT,
    AccountAdministration,
)
from extractflowia.application.artifact_purge import PURGE_ARTIFACT, ArtifactPurge
from extractflowia.application.artifact_retirement import (
    RETIRE_ARTIFACT,
    ArtifactRetirement,
)
from extractflowia.application.artifacts import (
    INSPECT_ARTIFACT,
    LIST_ARTIFACT_INVENTORY,
    READ_ARTIFACT,
    REGISTER_ARTIFACT,
    ArtifactOperations,
    ArtifactRegistration,
)
from extractflowia.application.audit import READ_SECURITY_AUDIT, SecurityAuditReview
from extractflowia.application.configuration_limits import (
    ConfigurationLayer,
    ExecutionLimits,
    LimitAuthority,
)
from extractflowia.application.credentials import (
    ACTIVATE_CREDENTIAL,
    DISABLE_CREDENTIAL,
    REGISTER_CREDENTIAL,
    REVOKE_CREDENTIAL,
    ROTATE_CREDENTIAL,
    VALIDATE_CREDENTIAL_METADATA,
    CredentialAdministration,
)
from extractflowia.application.entity_directory import LIST_ENTITIES, EntityDirectory
from extractflowia.application.entity_groups import (
    CREATE_ENTITY_GROUP,
    READ_ENTITY_GROUP,
    UPDATE_ENTITY_GROUP,
    EntityGroupAdministration,
)
from extractflowia.application.entity_import import (
    EntityColumnMapping,
    IdentifierColumn,
)
from extractflowia.application.entity_registration import (
    REGISTER_ENTITY,
    UPDATE_ENTITY,
    EntityImportConfirmation,
)
from extractflowia.application.execution_configuration_review import (
    READ_EXTRACTION_CONFIGURATION,
    ExecutionConfigurationReview,
)
from extractflowia.application.execution_preflight import (
    PREPARE_EXTRACTION,
    ExecutionPreflight,
    ExtractionPreflightError,
    PreflightIssue,
    PreflightReadinessIssue,
    PreflightSeverity,
)
from extractflowia.application.execution_preparation import (
    CAPTURE_EXTRACTION_CONFIGURATION,
    ExecutionPreparation,
    PreparationRequest,
)
from extractflowia.application.extraction_profiles import (
    DUPLICATE_EXTRACTION_PROFILE,
    READ_EXTRACTION_PROFILE,
    REVISE_EXTRACTION_PROFILE,
    SAVE_EXTRACTION_PROFILE,
    ExtractionProfileChangeError,
    ExtractionProfileCompatibility,
    ExtractionProfiles,
)
from extractflowia.application.metrics import OperationalMetrics
from extractflowia.application.plugin_catalog import (
    ACTIVATE_PLUGIN,
    DEACTIVATE_PLUGIN,
    DUPLICATE_PLUGIN,
    REGISTER_PLUGIN,
    REVISE_PLUGIN,
    PluginCatalogAdministration,
    PluginRevisionError,
)
from extractflowia.application.plugin_discovery import (
    PluginDiscovery,
    PluginDiscoveryOutcome,
    PluginDiscoveryUnavailable,
)
from extractflowia.application.plugin_resolution import (
    PluginResolutionError,
    PluginResolutionIssue,
    resolve_plugins,
)
from extractflowia.application.profile_defaults import (
    READ_DEFAULT_EXTRACTION_PROFILE,
    SET_DEFAULT_EXTRACTION_PROFILE,
    ProjectProfileDefaults,
)
from extractflowia.application.projects import (
    CREATE_PROJECT,
    UPDATE_PROJECT,
    ProjectAdministration,
)
from extractflowia.application.roles import (
    RoleAdministration,
    RoleChange,
    role_change_permission,
)
from extractflowia.application.schema_compiler import (
    SchemaCompilationError,
    compile_schema,
)
from extractflowia.application.schema_snapshots import (
    READ_SCHEMA_SNAPSHOT,
    SAVE_SCHEMA_SNAPSHOT,
    SchemaSnapshots,
)
from extractflowia.application.telemetry import TelemetryBuffer
from extractflowia.domain.entities import (
    Entity,
    EntityGroup,
    ExternalIdentifier,
    Project,
)
from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfile,
    ExtractionProfileReference,
)
from extractflowia.domain.identity import (
    EntityGroupId,
    EntityId,
    EvidenceId,
    ExecutionId,
    ProjectId,
    SnapshotId,
    VariableDefinitionRef,
    VariableId,
    VariableResultId,
)
from extractflowia.domain.plugins import PluginCategory, PluginManifest, PluginReference
from extractflowia.domain.results import (
    AcceptanceStatus,
    Availability,
    ProcessingStatus,
    ResultStatus,
    VariableResult,
)
from extractflowia.domain.temporal import (
    ObservationContext,
    ReferencePeriod,
    TemporalMetadata,
)
from extractflowia.domain.values import CanonicalValue, ValueKind, ValueMetadata
from extractflowia.domain.variables import VariableDefinition
from extractflowia.ports.artifacts import (
    ArtifactHoldKind,
    ArtifactId,
    ArtifactIntegrityError,
    ArtifactInventoryState,
    ArtifactKind,
    ArtifactLimitExceeded,
    ArtifactRecord,
    ArtifactReference,
    ArtifactRetained,
    ArtifactUnavailable,
)
from extractflowia.ports.observability import (
    OperationalEvent,
    OperationalEventType,
    OperationContext,
    OperationTelemetry,
)
from extractflowia.ports.persistence import (
    EntityRegistrationOutcome,
    PersistenceConstraintViolation,
    PersistenceUnavailable,
    StorageCapability,
    UnsupportedStorageCapabilities,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditEvent,
)
from extractflowia.security.authentication import (
    AuthenticationDenied,
    AuthenticationService,
    LoginAccount,
)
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
from extractflowia.security.credentials import (
    ActiveCredentialReference,
    CredentialCategory,
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    CredentialStatus,
    SecretAccess,
    SecretLocator,
)
from extractflowia.security.passwords import PasswordCredentials
from extractflowia.security.secrets import (
    VALIDATE_CREDENTIAL,
    SecretManager,
    SecretValue,
)
from extractflowia.security.sessions import (
    InvalidSession,
    SessionService,
    SessionUnavailable,
)

_ROOT = Path(__file__).resolve().parents[2]
_TEST_URL = "EXTRACTFLOWIA_TEST_POSTGRES_URL"
_LOOPBACK = {"127.0.0.1", "::1"}


def _local_test_url(raw: str) -> URL:
    try:
        url = make_url(raw)
    except (SQLAlchemyError, ValueError):
        pass
    else:
        if (
            url.drivername == "postgresql+psycopg"
            and url.host in _LOOPBACK
            and url.database == "extractflowia_test"
            and not url.query
        ):
            return url
    raise ValueError(
        "Use a psycopg URL for the dedicated loopback database extractflowia_test"
    )


def _migration_config(connection: Connection) -> Config:
    config = Config(str(_ROOT / "alembic.ini"))
    config.attributes["connection"] = connection
    return config


def _upgrade(connection: Connection, revision: str = "head") -> None:
    command.upgrade(_migration_config(connection), revision)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg://test@192.0.2.1/extractflowia_test",
        "postgresql+psycopg://test@127.0.0.1/production",
        "postgresql+psycopg://test@127.0.0.1/extractflowia_test?host=other.example",
        "postgresql+psycopg://test@localhost/extractflowia_test",
    ],
)
def test_integration_url_rejects_non_local_or_non_test_targets(url: str) -> None:
    with pytest.raises(ValueError, match="dedicated loopback"):
        _local_test_url(url)


async def _project_roundtrip(connection: AsyncConnection) -> None:
    schema = await connection.scalar(text("SELECT current_schema()"))
    assert isinstance(schema, str)
    persistence = await PostgreSQLProjectPersistence.open(
        connection, schema=schema, revision=_migration_head()
    )
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Fixture project", now, now)
    entity = Entity(
        EntityId(uuid4()),
        project.id,
        "Fixture entity",
        "region",
        now,
        now,
        ("Alias",),
        (ExternalIdentifier("example registry", "id-1"),),
    )
    async with persistence.transaction() as work:
        await work.projects.add(project)
        await work.entities.add(entity)
    async with persistence.transaction() as work:
        assert await work.projects.get(project.id) == project
        assert await work.entities.get(project.id, entity.id) == entity
        assert await work.entities.get(ProjectId(uuid4()), entity.id) is None

    uncommitted = Project(ProjectId(uuid4()), "Rolled back", now, now)
    orphan = Entity(EntityId(uuid4()), ProjectId(uuid4()), "Orphan", "region", now, now)
    with pytest.raises(PersistenceConstraintViolation):
        async with persistence.transaction() as work:
            await work.projects.add(uncommitted)
            await work.entities.add(orphan)
    async with persistence.transaction() as work:
        assert await work.projects.get(uncommitted.id) is None
        assert await work.entities.get(project.id, entity.id) == entity


async def _security_roundtrip(connection: AsyncConnection) -> None:
    store = PostgreSQLSecurityStore(connection)
    actor = Principal(uuid4(), PrincipalKind.USER)
    accounts = PostgreSQLLoginStore(
        connection,
        LoginAttemptLimits(1, 1, timedelta(minutes=1)),
        SecretValue(bytes(range(32))),
    )
    await accounts.create(
        LoginAccount(
            "session-fixture",
            actor,
            PasswordCredentials().hash("fixture password"),
            True,
        )
    )
    now = datetime(2026, 1, 1, tzinfo=UTC)
    session_service = SessionService(store, timedelta(minutes=10), clock=lambda: now)
    issued = await session_service.issue_for_authenticated_user(actor)
    token = issued.token.reveal()
    digest = sha256(token).digest()
    saved = await store.find(digest)
    assert saved is not None and saved.id == issued.id
    assert saved.token_digest == digest and await store.find(token) is None
    assert await session_service.authenticate(token) == actor
    with pytest.raises(PersistenceUnavailable, match="security operation"):
        await store.create(replace(saved, id=uuid4()))

    await session_service.logout(token)
    revoked = now
    now += timedelta(seconds=1)
    await session_service.logout(token)
    saved = await store.find(digest)
    assert saved is not None and saved.revoked_at == revoked
    with pytest.raises(InvalidSession):
        await session_service.authenticate(token)

    correlation = uuid4()
    approved = SecurityAuditEvent(
        uuid4(),
        now,
        SecurityAction.AUTHENTICATE,
        AuditOutcome.APPROVED,
        correlation,
        actor,
    )
    denied = replace(approved, id=uuid4(), outcome=AuditOutcome.DENIED, actor=None)
    await store.append(approved)
    await store.append(denied)
    records = await connection.execute(
        select(security_audit_events).where(
            security_audit_events.c.correlation_id == correlation
        )
    )
    assert {row.outcome: (row.actor_id, row.actor_kind) for row in records} == {
        "approved": (actor.id, "user"),
        "denied": (None, None),
    }


async def _login_roundtrip(connection: AsyncConnection) -> None:
    accounts = PostgreSQLLoginStore(
        connection,
        LoginAttemptLimits(per_account=2, per_client=3, window=timedelta(minutes=1)),
        SecretValue(bytes(range(32))),
    )
    security = PostgreSQLSecurityStore(connection)
    passwords = PasswordCredentials()
    actor = Principal(uuid4(), PrincipalKind.USER)
    password = "fictional account password"
    account = LoginAccount(
        "fixture-login", actor, passwords.hash(password), active=True
    )
    await accounts.create(account)
    with pytest.raises(PersistenceConstraintViolation) as failure:
        await accounts.create(
            replace(account, principal=Principal(uuid4(), PrincipalKind.USER))
        )
    assert await accounts.find(account.login_name) == account
    rendered = "".join(format_exception(failure.value))
    assert account.login_name not in rendered
    assert account.password_hash.encoded not in rendered
    assert "UniqueViolation" not in rendered

    sessions = SessionService(security, timedelta(minutes=10))
    service = AuthenticationService(
        accounts,
        accounts,
        passwords,
        sessions,
        passwords.hash("fictional dummy verifier"),
        max_verifications=1,
        audit=security,
    )
    login = await service.sign_in(
        account.login_name, password, client_id="fixture-client"
    )
    assert await sessions.authenticate(login.session.token.reveal()) == actor
    with pytest.raises(AuthenticationDenied):
        await service.sign_in(
            account.login_name, "wrong fixture", client_id="fixture-client"
        )
    with pytest.raises(AuthenticationDenied):
        await service.sign_in(account.login_name, password, client_id="fixture-client")

    # The account denial consumes the third client attempt, despite another eligible account.
    assert not await accounts.take_attempt("another-login", "fixture-client")
    assert not await accounts.take_attempt(account.login_name, "different-client")

    counters = await connection.execute(
        select(login_attempts.c.key_digest, login_attempts.c.attempt_count)
    )
    rows = counters.all()
    assert sorted(row.attempt_count for row in rows) == [1, 2, 3]
    assert all(len(row.key_digest) == 32 for row in rows)

    await connection.execute(
        update(login_attempts).values(expires_at=func.statement_timestamp())
    )
    renewed = await service.sign_in(
        account.login_name, password, client_id="fixture-client"
    )
    assert await sessions.authenticate(renewed.session.token.reveal()) == actor


async def _account_maintenance(connection: AsyncConnection) -> None:
    schema = await connection.scalar(text("SELECT current_schema()"))
    assert isinstance(schema, str)
    head = _migration_head()
    accounts = await PostgreSQLLoginStore.open(
        connection,
        LoginAttemptLimits(2, 2, timedelta(minutes=5)),
        SecretValue(bytes(range(32))),
        schema=schema,
        revision=head,
    )
    store = await PostgreSQLSecurityStore.open(connection, schema=schema, revision=head)
    sessions = SessionService(store, timedelta(minutes=10))
    user = Principal(uuid4(), PrincipalKind.USER)
    administrator = Principal(uuid4(), PrincipalKind.USER)
    role = Role(
        "fixture-account-administrator", frozenset({DISABLE_ACCOUNT, ENABLE_ACCOUNT})
    )

    class TestGrants:
        async def for_principal(self, principal: Principal) -> tuple[RoleGrant, ...]:
            if principal != administrator:
                return ()
            return (RoleGrant(principal, role.name, AccessScope(ScopeKind.PLATFORM)),)

    administration = AccountAdministration(
        AuthorizationService((role,), TestGrants()), accounts, store
    )
    await accounts.create(
        LoginAccount(
            "maintenance-fixture",
            user,
            PasswordCredentials().hash("fixture password"),
            True,
        )
    )
    issued = await sessions.issue_for_authenticated_user(user)
    token = issued.token.reveal()
    correlation = uuid4()
    existing = SecurityAuditEvent(
        uuid4(),
        datetime.now(UTC),
        SecurityAction.AUTHENTICATE,
        AuditOutcome.APPROVED,
        correlation,
        user,
    )
    await store.append(existing)
    with pytest.raises(AuthorizationDenied):
        await administration.set_active(
            user, user.id, False, correlation_id=correlation
        )
    assert await sessions.authenticate(token) == user

    with patch(
        "extractflowia.adapters.postgresql.login.uuid4", return_value=existing.id
    ):
        with pytest.raises(PersistenceConstraintViolation):
            await administration.set_active(
                administrator, user.id, False, correlation_id=correlation
            )
    assert await sessions.authenticate(token) == user

    assert await administration.set_active(
        administrator, user.id, False, correlation_id=correlation
    )
    assert not await administration.set_active(
        administrator, user.id, False, correlation_id=correlation
    )
    with pytest.raises(InvalidSession):
        await sessions.authenticate(token)
    with pytest.raises(SessionUnavailable):
        await sessions.issue_for_authenticated_user(user)
    assert await administration.set_active(
        administrator, user.id, True, correlation_id=correlation
    )
    with pytest.raises(InvalidSession):
        await sessions.authenticate(token)
    assert (await sessions.issue_for_authenticated_user(user)).id != issued.id

    audit = await connection.execute(
        select(security_audit_events).where(
            security_audit_events.c.resource_id == user.id
        )
    )
    assert {
        (row.action, row.outcome, row.actor_id, row.correlation_id) for row in audit
    } == {
        ("disable_account", "denied", user.id, correlation),
        ("disable_account", "approved", administrator.id, correlation),
        ("enable_account", "approved", administrator.id, correlation),
    }

    assert await accounts.take_attempt("old-account", "old-client")
    await connection.execute(
        update(login_attempts).values(expires_at=func.statement_timestamp())
    )
    assert await accounts.take_attempt("fresh-account", "fresh-client")
    assert await accounts.purge_expired_attempts(batch_size=1) == 1
    assert await accounts.purge_expired_attempts(batch_size=5) == 1
    assert await accounts.purge_expired_attempts(batch_size=5) == 0
    assert (
        await connection.scalar(select(func.count()).select_from(login_attempts)) == 2
    )


async def _role_roundtrip(connection: AsyncConnection) -> None:
    schema = await connection.scalar(text("SELECT current_schema()"))
    assert isinstance(schema, str)
    store = await PostgreSQLRoleGrantStore.open(
        connection, schema=schema, revision=_migration_head()
    )
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Fixture role project", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(project)

    actor = Principal(uuid4(), PrincipalKind.USER)
    worker = Principal(uuid4(), PrincipalKind.SERVICE)
    project_scope = AccessScope(ScopeKind.PROJECT, project.id)
    platform_scope = AccessScope(ScopeKind.PLATFORM)
    read = Permission("execution", "read")
    role = Role("fixture-reader", frozenset({read}))
    project_grant = RoleGrant(worker, role.name, project_scope)
    platform_grant = RoleGrant(worker, role.name, platform_scope)
    authorization = AuthorizationService((role,), store)
    correlation = uuid4()

    assert await store.grant(project_grant, actor=actor, correlation_id=correlation)
    assert not await store.grant(project_grant, actor=actor, correlation_id=correlation)
    await authorization.require(worker, read, project_scope)
    with pytest.raises(AuthorizationDenied):
        await authorization.require(worker, read, platform_scope)
    with pytest.raises(AuthorizationDenied):
        await authorization.require(
            Principal(worker.id, PrincipalKind.USER), read, project_scope
        )
    assert await store.grant(platform_grant, actor=actor, correlation_id=correlation)
    assert not await store.grant(
        platform_grant, actor=actor, correlation_id=correlation
    )
    await authorization.require(worker, read, platform_scope)

    assert await store.revoke(project_grant, actor=actor, correlation_id=correlation)
    assert not await store.revoke(
        project_grant, actor=actor, correlation_id=correlation
    )
    await authorization.require(worker, read, platform_scope)
    with pytest.raises(AuthorizationDenied):
        await authorization.require(worker, read, project_scope)
    assert await store.grant(project_grant, actor=actor, correlation_id=correlation)
    await authorization.require(worker, read, project_scope)

    grants = await connection.execute(
        select(role_grants.c.id, role_grants.c.revoked_at).where(
            role_grants.c.project_id == project.id
        )
    )
    prior, current = sorted(grants, key=lambda row: row.revoked_at is None)
    assert prior.revoked_at is not None and current.revoked_at is None
    audit = await connection.execute(
        select(
            security_audit_events.c.resource_id, security_audit_events.c.action
        ).where(security_audit_events.c.correlation_id == correlation)
    )
    assert {row.action for row in audit if row.resource_id == prior.id} == {
        "grant_role",
        "revoke_role",
    }


async def _delegation_roundtrip(connection: AsyncConnection) -> None:
    store = PostgreSQLRoleGrantStore(connection)
    security = PostgreSQLSecurityStore(connection)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Delegation fixture project", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(project)

    bootstrap = Principal(uuid4(), PrincipalKind.USER)
    delegator = Principal(uuid4(), PrincipalKind.USER)
    worker = Principal(uuid4(), PrincipalKind.SERVICE)
    scope = AccessScope(ScopeKind.PROJECT, project.id)
    permission = Permission("execution", "read")
    reader = Role("fixture-delegated-reader", frozenset({permission}))
    administrator = Role(
        "fixture-project-delegator",
        frozenset({role_change_permission(reader.name, RoleChange.GRANT)}),
    )
    correlation = uuid4()
    assert await store.grant(
        RoleGrant(delegator, administrator.name, scope),
        actor=bootstrap,
        correlation_id=uuid4(),
    )
    authorization = AuthorizationService((reader, administrator), store)
    service = RoleAdministration(
        authorization, store, security, frozenset({reader.name, administrator.name})
    )
    grant = RoleGrant(worker, reader.name, scope)

    with pytest.raises(AuthorizationDenied):
        await service.change(
            delegator,
            replace(grant, scope=AccessScope(ScopeKind.PLATFORM)),
            RoleChange.GRANT,
            correlation_id=correlation,
        )
    assert await service.change(
        delegator, grant, RoleChange.GRANT, correlation_id=correlation
    )
    with pytest.raises(AuthorizationDenied):
        await service.change(
            delegator, grant, RoleChange.REVOKE, correlation_id=correlation
        )
    await authorization.require(worker, permission, scope)

    records = await connection.execute(
        select(security_audit_events.c.action, security_audit_events.c.outcome).where(
            security_audit_events.c.correlation_id == correlation
        )
    )
    assert {tuple(row) for row in records} == {
        ("grant_role", "denied"),
        ("grant_role", "approved"),
        ("revoke_role", "denied"),
    }


@pytest.mark.parametrize(
    "case",
    [
        _project_roundtrip,
        _security_roundtrip,
        _login_roundtrip,
        _account_maintenance,
        _role_roundtrip,
        _delegation_roundtrip,
    ],
    ids=["projects", "security", "account-login", "maintenance", "roles", "delegation"],
)
def test_live_postgresql_transactions(
    case: Callable[[AsyncConnection], Awaitable[None]],
) -> None:
    _run_live_case(case)


def test_live_postgresql_rolls_back_timed_out_project_transaction() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        store = await PostgreSQLProjectPersistence.open(
            connection, schema=schema, revision=_migration_head()
        )
        now = datetime(2026, 1, 1, tzinfo=UTC)
        existing = Project(ProjectId(uuid4()), "Existing fixture project", now, now)
        interrupted = Project(
            ProjectId(uuid4()), "Interrupted fixture project", now, now
        )
        entity = Entity(
            EntityId(uuid4()), interrupted.id, "Fixture", "region", now, now
        )
        async with store.transaction() as work:
            await work.projects.add(existing)

        with pytest.raises(PersistenceUnavailable) as failure:
            async with store.transaction() as work:
                await work.projects.add(interrupted)
                await work.entities.add(entity)
                original = await connection.scalar(text("SHOW statement_timeout"))
                await connection.execute(
                    text(
                        "SELECT pg_catalog.set_config('statement_timeout', '25ms', true)"
                    )
                )
                await connection.execute(text("SELECT pg_catalog.pg_sleep(0.25)"))
        assert str(failure.value) == "PostgreSQL transaction could not complete"
        assert failure.value.__cause__ is None and failure.value.__suppress_context__
        assert await connection.scalar(text("SHOW statement_timeout")) == original

        async with store.transaction() as work:
            assert await work.projects.get(existing.id) == existing
            assert await work.projects.get(interrupted.id) is None
            assert await work.entities.get(interrupted.id, entity.id) is None
            await work.projects.add(interrupted)
            await work.entities.add(entity)
        async with store.transaction() as work:
            assert await work.projects.get(interrupted.id) == interrupted
            assert await work.entities.get(interrupted.id, entity.id) == entity

    _run_live_case(scenario)


def test_live_postgresql_recovers_pool_after_connection_loss() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        backend = await connection.scalar(text("SELECT pg_catalog.pg_backend_pid()"))
        store = await PostgreSQLProjectPersistence.open(
            connection, schema=schema, revision=_migration_head()
        )
        now = datetime(2026, 1, 1, tzinfo=UTC)
        project = Project(ProjectId(uuid4()), "Disconnected fixture project", now, now)
        entity = Entity(EntityId(uuid4()), project.id, "Fixture", "region", now, now)

        with pytest.raises(PersistenceUnavailable) as failure:
            async with store.transaction() as work:
                await work.projects.add(project)
                await work.entities.add(entity)
                assert await work.entities.get(project.id, entity.id) == entity
                raw = await connection.get_raw_connection()
                driver = raw.driver_connection
                assert isinstance(driver, psycopg.AsyncConnection)
                await driver.close()
                await work.projects.get(project.id)

        assert str(failure.value) == "PostgreSQL transaction could not complete"
        assert failure.value.__suppress_context__
        assert connection.invalidated

        async with connection.engine.begin() as recovered:
            new_backend = await recovered.scalar(
                text("SELECT pg_catalog.pg_backend_pid()")
            )
            assert new_backend is not None and new_backend != backend
            fixture_schema = await recovered.scalar(
                text(
                    "SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname = :schema"
                ),
                {"schema": schema},
            )
            assert fixture_schema is None

    _run_live_case(scenario)


def test_live_postgresql_isolates_concurrent_project_writes() -> None:
    async def scenario(engine: AsyncEngine) -> None:
        async with _committed_test_schema(engine) as schema:
            async with engine.connect() as writer, engine.connect() as contender:
                for connection in (writer, contender):
                    await connection.execute(text(f'SET search_path TO "{schema}"'))
                    await connection.commit()
                head = _migration_head()
                first = await PostgreSQLProjectPersistence.open(
                    writer, schema=schema, revision=head
                )
                second = await PostgreSQLProjectPersistence.open(
                    contender, schema=schema, revision=head
                )
                contender_pid = await contender.scalar(
                    text("SELECT pg_catalog.pg_backend_pid()")
                )
                await writer.commit()
                await contender.commit()
                now = datetime(2026, 1, 1, tzinfo=UTC)
                winner = Project(ProjectId(uuid4()), "First writer", now, now)
                duplicate = replace(winner, name="Second writer")
                losing_write = replace(duplicate, id=ProjectId(uuid4()))

                async def competing_write() -> None:
                    with pytest.raises(PersistenceConstraintViolation):
                        async with second.transaction() as work:
                            assert await work.projects.get(winner.id) is None
                            await work.projects.add(losing_write)
                            await work.projects.add(duplicate)

                async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
                    async with first.transaction() as work:
                        await work.projects.add(winner)
                        tasks.create_task(competing_write())
                        while not await writer.scalar(
                            text(
                                "SELECT cardinality(pg_catalog.pg_blocking_pids(:pid)) > 0"
                            ),
                            {"pid": contender_pid},
                        ):
                            await asyncio.sleep(0.01)

                async with second.transaction() as work:
                    assert await work.projects.get(winner.id) == winner
                    assert await work.projects.get(losing_write.id) is None

    _run_live_engine(scenario)


def test_live_entity_identity_migration_preserves_legacy_conflicts() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        now = datetime.now(UTC)
        project = Project(ProjectId(uuid4()), "Legacy fixture", now, now)
        other = replace(project, id=ProjectId(uuid4()), name="Other fixture")
        store = PostgreSQLProjectPersistence(connection)
        async with store.transaction() as work:
            await work.projects.add(project)
            await work.projects.add(other)

        identifier = ExternalIdentifier("registry", "é-001")
        for name in ("First legacy entity", "Second legacy entity"):
            await connection.execute(
                insert(entity_table).values(
                    id=uuid4(),
                    project_id=project.id,
                    name=name,
                    entity_type="region",
                    created_at=now,
                    updated_at=now,
                    aliases=[],
                    external_ids=[
                        {"namespace": identifier.namespace, "value": identifier.value}
                    ],
                )
            )
        await connection.run_sync(_upgrade)
        assert (
            await connection.scalar(
                select(func.count())
                .select_from(entity_table)
                .where(entity_table.c.project_id == project.id)
            )
            == 2
        )
        reserved = await connection.execute(
            select(entity_external_identities.c.entity_id).where(
                entity_external_identities.c.project_id == project.id
            )
        )
        assert reserved.all() == [(None,)]

        store = await PostgreSQLProjectPersistence.open(
            connection, schema=schema, revision=_migration_head()
        )
        conflict = Entity(
            EntityId(uuid4()),
            project.id,
            "New entity",
            "region",
            now,
            now,
            external_ids=(identifier,),
        )
        with pytest.raises(PersistenceConstraintViolation):
            async with store.transaction() as work:
                await work.entities.add(conflict)
        async with store.transaction() as work:
            assert await work.entities.get(project.id, conflict.id) is None
            accepted = replace(conflict, project_id=other.id)
            await work.entities.add(accepted)
            assert await work.entities.get(other.id, accepted.id) == accepted
        with pytest.raises(PersistenceConstraintViolation):
            async with store.transaction() as work:
                await work.entities.add(replace(accepted, id=EntityId(uuid4())))

    _run_live_case(scenario, revision="0015")


def test_live_csv_confirmation_registers_valid_rows_once_and_audits_writes() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        now = datetime.now(UTC)
        project = Project(ProjectId(uuid4()), "Import fixture", now, now)
        other = replace(project, id=ProjectId(uuid4()), name="Other fixture")
        projects = PostgreSQLProjectPersistence(connection)
        async with projects.transaction() as work:
            await work.projects.add(project)
            await work.projects.add(other)
            await work.entities.add(
                Entity(
                    EntityId(uuid4()),
                    project.id,
                    "Existing",
                    "region",
                    now,
                    now,
                    external_ids=(ExternalIdentifier("registry", "E-1"),),
                )
            )

        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        entities = await PostgreSQLEntityRegistration.open(
            connection, schema=schema, revision=_migration_head()
        )
        audit = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        actor = Principal(uuid4(), PrincipalKind.USER)
        role = Role("entity-import-fixture", frozenset({REGISTER_ENTITY}))
        assert await grants.grant(
            RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)),
            actor=actor,
            correlation_id=uuid4(),
        )
        confirmation = EntityImportConfirmation(
            AuthorizationService((role,), grants), entities, audit
        )
        mapping = EntityColumnMapping(
            "name", "type", (IdentifierColumn("identity", "registry"),)
        )
        preview = preview_entity_csv(
            BytesIO(
                b"name,type,identity\nDuplicate,region,E-1\nInvalid,,E-2\nNew,region,E-3\n"
            ),
            mapping,
        )
        batch = uuid4()
        correlation = uuid4()
        with pytest.raises(AuthorizationDenied):
            await confirmation.confirm(
                actor,
                other.id,
                preview,
                registration_id=batch,
                correlation_id=correlation,
            )
        report = await confirmation.confirm(
            actor,
            project.id,
            preview,
            registration_id=batch,
            correlation_id=correlation,
        )
        assert report.problems == preview.problems
        assert [(row.row_number, row.outcome) for row in report.rows] == [
            (2, EntityRegistrationOutcome.CONFLICT),
            (4, EntityRegistrationOutcome.CREATED),
        ]
        registered = report.rows[1].entity_id
        assert registered is not None
        retry = await confirmation.confirm(
            actor,
            project.id,
            preview,
            registration_id=batch,
            correlation_id=correlation,
        )
        assert retry.rows[1].outcome is EntityRegistrationOutcome.ALREADY_CREATED
        assert retry.rows[1].entity_id == registered
        async with projects.transaction() as work:
            assert await work.entities.get(other.id, registered) is None
            created = await work.entities.get(project.id, registered)
            assert created is not None and created.name == "New"

        prior_audit = await connection.scalar(
            select(security_audit_events.c.id).where(
                security_audit_events.c.resource_id == registered,
                security_audit_events.c.action == SecurityAction.REGISTER_ENTITY.value,
            )
        )
        assert prior_audit is not None
        second = preview_entity_csv(
            BytesIO(b"name,type,identity\nAnother,region,E-4\n"), mapping
        )
        second_batch = uuid4()
        with patch(
            "extractflowia.adapters.postgresql.projects.uuid4", return_value=prior_audit
        ):
            with pytest.raises(PersistenceUnavailable):
                await confirmation.confirm(
                    actor,
                    project.id,
                    second,
                    registration_id=second_batch,
                    correlation_id=correlation,
                )
        retried_after_audit_failure = await confirmation.confirm(
            actor,
            project.id,
            second,
            registration_id=second_batch,
            correlation_id=correlation,
        )
        assert (
            retried_after_audit_failure.rows[0].outcome
            is EntityRegistrationOutcome.CREATED
        )
        approvals = await connection.scalar(
            select(func.count())
            .select_from(security_audit_events)
            .where(
                security_audit_events.c.resource_id == registered,
                security_audit_events.c.action == SecurityAction.REGISTER_ENTITY.value,
                security_audit_events.c.outcome == AuditOutcome.APPROVED.value,
            )
        )
        assert approvals == 1
        duplicated = preview_entity_csv(
            BytesIO(b"name,type,identity\nFirst,region,E-5\nSecond,region,E-5\n"),
            mapping,
        )
        resolved = await confirmation.confirm(
            actor,
            project.id,
            duplicated,
            registration_id=uuid4(),
            correlation_id=correlation,
            selected_rows=frozenset({3}),
        )
        assert len(resolved.rows) == 1
        allowed = resolved.rows[0]
        assert allowed.row_number == 3 and allowed.entity_id is not None
        async with projects.transaction() as work:
            selected = await work.entities.get(project.id, allowed.entity_id)
            assert selected is not None and selected.name == "Second"

    _run_live_case(scenario)


def test_live_project_and_manual_entity_creation_require_distinct_scopes() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        head = _migration_head()
        project_store = await PostgreSQLProjectRegistration.open(
            connection, schema=schema, revision=head, editing=True
        )
        entity_store = await PostgreSQLEntityRegistration.open(
            connection, schema=schema, revision=head, editing=True
        )
        audit = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        admin = Principal(uuid4(), PrincipalKind.USER)
        operator = Principal(uuid4(), PrincipalKind.USER)
        permissions = Role(
            "manual-registration-fixture",
            frozenset(
                {
                    CREATE_PROJECT,
                    UPDATE_PROJECT,
                    REGISTER_ENTITY,
                    UPDATE_ENTITY,
                    LIST_ENTITIES,
                }
            ),
        )
        assert await grants.grant(
            RoleGrant(admin, permissions.name, AccessScope(ScopeKind.PLATFORM)),
            actor=admin,
            correlation_id=uuid4(),
        )
        authorization = AuthorizationService((permissions,), grants)
        projects = ProjectAdministration(authorization, project_store, audit)
        entities = EntityImportConfirmation(authorization, entity_store, audit)
        now = datetime.now(UTC)
        project = Project(ProjectId(uuid4()), "Manual project fixture", now, now)
        correlation = uuid4()
        assert await projects.create(admin, project, correlation_id=correlation)
        assert not await projects.create(admin, project, correlation_id=correlation)
        with pytest.raises(PersistenceConstraintViolation):
            await projects.create(
                admin, replace(project, name="Different"), correlation_id=correlation
            )

        assert await grants.grant(
            RoleGrant(
                operator, permissions.name, AccessScope(ScopeKind.PROJECT, project.id)
            ),
            actor=admin,
            correlation_id=uuid4(),
        )
        other = replace(project, id=ProjectId(uuid4()), name="Other fixture")
        with pytest.raises(AuthorizationDenied):
            await projects.create(operator, other, correlation_id=correlation)
        entity = Entity(
            EntityId(UUID(int=1)), project.id, "Manual entity", "region", now, now
        )
        with pytest.raises(AuthorizationDenied):
            await entities.register_manual(admin, entity, correlation_id=correlation)
        assert await entities.register_manual(
            operator, entity, correlation_id=correlation
        ) is (EntityRegistrationOutcome.CREATED)
        assert await entities.register_manual(
            operator, entity, correlation_id=correlation
        ) is (EntityRegistrationOutcome.ALREADY_CREATED)

        events = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(security_audit_events.c.correlation_id == correlation)
        )
        recorded_events = [tuple(event) for event in events]
        assert len(recorded_events) == 4
        assert set(recorded_events) == {
            (SecurityAction.CREATE_PROJECT, AuditOutcome.APPROVED),
            (SecurityAction.CREATE_PROJECT, AuditOutcome.DENIED),
            (SecurityAction.REGISTER_ENTITY, AuditOutcome.APPROVED),
            (SecurityAction.REGISTER_ENTITY, AuditOutcome.DENIED),
        }
        async with PostgreSQLProjectPersistence(connection).transaction() as work:
            assert await work.projects.get(project.id) == project
            assert await work.projects.get(other.id) is None
            assert await work.entities.get(project.id, entity.id) == entity

        persistence = PostgreSQLProjectPersistence(connection)
        second = replace(entity, id=EntityId(UUID(int=3)), name="Second")
        foreign = replace(entity, id=EntityId(UUID(int=2)), project_id=other.id)
        async with persistence.transaction() as work:
            await work.projects.add(other)
            await work.entities.add(second)
            await work.entities.add(foreign)
        directory = EntityDirectory(authorization, persistence, audit)
        view = uuid4()
        first_page = await directory.list_by_project(
            operator, project.id, correlation_id=view, limit=1
        )
        assert first_page.items == (entity,) and first_page.next_cursor == entity.id
        final_page = await directory.list_by_project(
            operator,
            project.id,
            correlation_id=view,
            limit=1,
            after=first_page.next_cursor,
        )
        assert final_page.items == (second,) and final_page.next_cursor is None
        with pytest.raises(AuthorizationDenied):
            await directory.list_by_project(
                operator, other.id, correlation_id=view, limit=1
            )

        edit_id = uuid4()
        with pytest.raises(AuthorizationDenied):
            await projects.edit(
                admin,
                project,
                name="Renamed project",
                description="Updated fixture",
                correlation_id=edit_id,
            )
        assert await projects.edit(
            operator,
            project,
            name="Renamed project",
            description="Updated fixture",
            correlation_id=edit_id,
        )
        assert not await projects.edit(
            operator,
            project,
            name="Renamed project",
            description="Updated fixture",
            correlation_id=edit_id,
        )
        async with persistence.transaction() as work:
            updated = await work.projects.get(project.id)
        assert updated is not None
        assert (
            updated.name == "Renamed project"
            and updated.description == "Updated fixture"
        )
        assert (
            updated.created_at == project.created_at
            and updated.updated_at > project.updated_at
        )
        edits = await connection.execute(
            select(security_audit_events.c.outcome).where(
                security_audit_events.c.action == SecurityAction.UPDATE_PROJECT.value,
                security_audit_events.c.correlation_id == edit_id,
            )
        )
        assert sorted(edits.scalars()) == ["approved", "denied"]

        entity_edit = uuid4()
        assert await entities.edit_manual(
            operator,
            entity,
            name="Updated entity",
            entity_type="site",
            aliases=("Alternate name",),
            correlation_id=entity_edit,
        )
        assert not await entities.edit_manual(
            operator,
            entity,
            name="Stale entity",
            entity_type="site",
            aliases=(),
            correlation_id=entity_edit,
        )
        async with persistence.transaction() as work:
            edited_entity = await work.entities.get(project.id, entity.id)
        assert edited_entity is not None
        assert edited_entity.name == "Updated entity"
        assert edited_entity.entity_type == "site"
        assert edited_entity.aliases == ("Alternate name",)
        assert edited_entity.external_ids == entity.external_ids
        assert (
            await connection.scalar(
                select(func.count())
                .select_from(security_audit_events)
                .where(
                    security_audit_events.c.correlation_id == entity_edit,
                    security_audit_events.c.action
                    == SecurityAction.UPDATE_ENTITY.value,
                    security_audit_events.c.outcome == AuditOutcome.APPROVED.value,
                )
            )
            == 1
        )

    _run_live_case(scenario)


def test_live_entity_groups_enforce_project_scoped_membership_and_permissions() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        now = datetime.now(UTC)
        project = Project(ProjectId(uuid4()), "Groups fixture", now, now)
        other = replace(project, id=ProjectId(uuid4()), name="Other fixture")
        member = Entity(
            EntityId(UUID(int=1)), project.id, "Local member", "region", now, now
        )
        second_member = replace(member, id=EntityId(UUID(int=3)), name="Second member")
        foreign_member = replace(member, id=EntityId(uuid4()), project_id=other.id)
        async with PostgreSQLProjectPersistence(connection).transaction() as work:
            await work.projects.add(project)
            await work.projects.add(other)
            await work.entities.add(member)
            await work.entities.add(second_member)
            await work.entities.add(foreign_member)

        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        store = await PostgreSQLEntityGroups.open(
            connection,
            schema=schema,
            revision=_migration_head(),
            editing=True,
            browse_members=True,
        )
        audit = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        actor = Principal(uuid4(), PrincipalKind.USER)
        role = Role(
            "entity-group-fixture",
            frozenset(
                {
                    CREATE_ENTITY_GROUP,
                    READ_ENTITY_GROUP,
                    UPDATE_ENTITY_GROUP,
                    LIST_ENTITIES,
                }
            ),
        )
        assert await grants.grant(
            RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)),
            actor=actor,
            correlation_id=uuid4(),
        )
        operations = EntityGroupAdministration(
            AuthorizationService((role,), grants), store, audit
        )
        group = EntityGroup(
            EntityGroupId(uuid4()), project.id, "Review cohort", frozenset({member.id})
        )
        invalid = replace(group, members=frozenset({member.id, foreign_member.id}))
        correlation = uuid4()
        with pytest.raises(PersistenceConstraintViolation):
            await operations.create(actor, invalid, correlation_id=correlation)
        assert (
            await operations.get(
                actor, project.id, group.id, correlation_id=correlation
            )
            is None
        )

        assert await operations.create(actor, group, correlation_id=correlation)
        assert not await operations.create(actor, group, correlation_id=correlation)
        assert (
            await operations.get(
                actor, project.id, group.id, correlation_id=correlation
            )
            == group
        )
        assert await store.get(other.id, group.id) is None
        with pytest.raises(AuthorizationDenied):
            await operations.get(actor, other.id, group.id, correlation_id=correlation)
        with pytest.raises(AuthorizationDenied):
            await operations.create(
                actor, replace(group, project_id=other.id), correlation_id=correlation
            )

        collection = replace(
            group,
            id=EntityGroupId(uuid4()),
            members=frozenset({member.id, second_member.id}),
        )
        page_correlation = uuid4()
        assert await operations.create(
            actor, collection, correlation_id=page_correlation
        )
        page = await operations.list_members(
            actor, project.id, collection.id, correlation_id=page_correlation, limit=1
        )
        assert page.items == (member,) and page.next_cursor == member.id
        tail = await operations.list_members(
            actor,
            project.id,
            collection.id,
            correlation_id=page_correlation,
            limit=1,
            after=page.next_cursor,
        )
        assert tail.items == (second_member,) and tail.next_cursor is None
        with pytest.raises(AuthorizationDenied):
            await operations.list_members(
                actor, other.id, collection.id, correlation_id=page_correlation, limit=1
            )

        update_correlation = uuid4()
        with pytest.raises(PersistenceConstraintViolation):
            await operations.update(
                actor,
                group,
                replace(group, members=frozenset({foreign_member.id})),
                correlation_id=update_correlation,
            )
        assert await store.get(project.id, group.id) == group
        edited = replace(group, name="Updated cohort", members=frozenset())
        assert await operations.update(
            actor, group, edited, correlation_id=update_correlation
        )
        assert not await operations.update(
            actor, group, edited, correlation_id=update_correlation
        )
        assert await store.get(project.id, group.id) == edited
        update_events = await connection.scalar(
            select(func.count())
            .select_from(security_audit_events)
            .where(
                security_audit_events.c.correlation_id == update_correlation,
                security_audit_events.c.action
                == SecurityAction.UPDATE_ENTITY_GROUP.value,
                security_audit_events.c.outcome == AuditOutcome.APPROVED.value,
            )
        )
        assert update_events == 1

        result = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(
                security_audit_events.c.resource_id == group.id,
                security_audit_events.c.correlation_id == correlation,
            )
        )
        records = [tuple(row) for row in result]
        assert len(records) == 3
        assert set(records) == {
            (SecurityAction.CREATE_ENTITY_GROUP, AuditOutcome.APPROVED),
            (SecurityAction.CREATE_ENTITY_GROUP, AuditOutcome.DENIED),
            (SecurityAction.READ_ENTITY_GROUP, AuditOutcome.DENIED),
        }

    _run_live_case(scenario)


def test_live_plugin_versions_preserve_history_and_audit_availability(
    tmp_path: Path,
) -> None:
    async def scenario(connection: AsyncConnection) -> None:
        store = PostgreSQLPluginCatalog(connection)
        audit = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        actor = Principal(uuid4(), PrincipalKind.USER)
        role = Role(
            "plugin-fixture",
            frozenset(
                {
                    REGISTER_PLUGIN,
                    ACTIVATE_PLUGIN,
                    DEACTIVATE_PLUGIN,
                    REVISE_PLUGIN,
                    DUPLICATE_PLUGIN,
                }
            ),
        )
        assert await grants.grant(
            RoleGrant(actor, role.name, AccessScope(ScopeKind.PLATFORM)),
            actor=actor,
            correlation_id=uuid4(),
        )
        catalog = PluginCatalogAdministration(
            AuthorizationService((role,), grants),
            store,
            audit,
            framework_version="v1",
        )
        definition = VariableDefinition(
            VariableDefinitionRef(VariableId(uuid4()), "v1"),
            "Fixture",
            "Observed fixture",
            ValueKind.DECIMAL,
            minimum_value=Decimal("0.1000000000000000001"),
        )
        dependency = PluginManifest(
            PluginReference(uuid4(), "v1"),
            "Base",
            "Base fixture",
            PluginCategory.CORE,
            (definition,),
        )
        plugin = replace(
            dependency,
            reference=PluginReference(uuid4(), "v1"),
            dependencies=(dependency.reference,),
        )
        correlation = uuid4()
        denied = Principal(uuid4(), PrincipalKind.USER)
        with pytest.raises(AuthorizationDenied):
            await catalog.register(denied, plugin, correlation_id=correlation)
        assert await store.get(plugin.reference) is None
        assert await catalog.register(actor, plugin, correlation_id=correlation)
        assert not await catalog.register(actor, plugin, correlation_id=correlation)
        assert await store.available() == ()
        with pytest.raises(PersistenceConstraintViolation):
            await catalog.register(
                actor, replace(plugin, name="Changed"), correlation_id=correlation
            )
        with pytest.raises(PluginResolutionError) as unresolved:
            await catalog.set_active(
                actor, plugin.reference, active=True, correlation_id=correlation
            )
        assert unresolved.value.issue is PluginResolutionIssue.MISSING_PLUGIN

        conflicting_variable = replace(
            dependency, variables=(replace(definition, minimum_value=Decimal("0.5")),)
        )
        with pytest.raises(PersistenceConstraintViolation, match="Variable version"):
            await catalog.register(
                actor, conflicting_variable, correlation_id=correlation
            )
        assert await store.get(dependency.reference) is None
        assert await catalog.register(actor, dependency, correlation_id=correlation)
        for entry in (dependency, plugin):
            assert await catalog.set_active(
                actor, entry.reference, active=True, correlation_id=correlation
            )
        assert not await catalog.set_active(
            actor, plugin.reference, active=True, correlation_id=correlation
        )
        assert resolve_plugins(
            (plugin.reference,), await store.available(), framework_version="v1"
        ) == (dependency, plugin)
        assert await catalog.set_active(
            actor, plugin.reference, active=False, correlation_id=correlation
        )
        assert await store.available() == (dependency,)
        assert await store.get(plugin.reference) == plugin

        rows = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(security_audit_events.c.correlation_id == correlation)
        )
        assert sorted(tuple(row) for row in rows) == sorted(
            [
                (SecurityAction.REGISTER_PLUGIN, AuditOutcome.DENIED),
                (SecurityAction.REGISTER_PLUGIN, AuditOutcome.APPROVED),
                (SecurityAction.REGISTER_PLUGIN, AuditOutcome.APPROVED),
                (SecurityAction.ACTIVATE_PLUGIN, AuditOutcome.APPROVED),
                (SecurityAction.ACTIVATE_PLUGIN, AuditOutcome.APPROVED),
                (SecurityAction.DEACTIVATE_PLUGIN, AuditOutcome.APPROVED),
            ]
        )

        directory = tmp_path / "plugins"
        directory.mkdir()
        discovered = replace(
            plugin, reference=PluginReference(plugin.reference.id, "v2")
        )
        conflicting = replace(
            plugin, reference=PluginReference(plugin.reference.id, "v3")
        )
        (directory / "a.json").write_bytes(export_plugin_manifest(discovered))
        (directory / "b.yaml").write_bytes(b"schema_version: [")
        (directory / "c.json").symlink_to(directory / "a.json")
        (directory / "d.json").write_bytes(export_plugin_manifest(conflicting))
        (directory / "e.json").write_bytes(
            export_plugin_manifest(replace(conflicting, name="Conflicting"))
        )
        bounded = PluginDiscovery(
            LocalPluginDirectories((directory,), max_entries=4), catalog
        )
        with pytest.raises(AuthorizationDenied):
            await bounded.discover(denied, correlation_id=uuid4())
        with pytest.raises(PluginDiscoveryUnavailable, match="entry limit"):
            await bounded.discover(actor, correlation_id=uuid4())
        assert await store.get(discovered.reference) is None

        discovery = PluginDiscovery(LocalPluginDirectories((directory,)), catalog)
        result = await discovery.discover(actor, correlation_id=uuid4())
        assert [item.outcome for item in result] == [
            PluginDiscoveryOutcome.REGISTERED,
            PluginDiscoveryOutcome.INVALID,
            PluginDiscoveryOutcome.INVALID,
            PluginDiscoveryOutcome.CONFLICT,
            PluginDiscoveryOutcome.CONFLICT,
        ]
        assert result[0].reference == discovered.reference
        assert await store.get(discovered.reference) == discovered
        assert await store.get(conflicting.reference) is None
        assert await store.available() == (dependency,)
        retried = await discovery.discover(actor, correlation_id=uuid4())
        assert retried[0].outcome is PluginDiscoveryOutcome.EXISTING
        assert retried[1:] == result[1:]

        revision_correlation = uuid4()
        revised_definition = replace(definition, minimum_value=Decimal("0.2"))
        revised = replace(
            plugin,
            reference=PluginReference(plugin.reference.id, "v4"),
            variables=(revised_definition,),
        )
        with pytest.raises(AuthorizationDenied):
            await catalog.revise(
                denied, plugin.reference, revised, correlation_id=revision_correlation
            )
        with pytest.raises(PluginRevisionError, match="Changed variable definitions"):
            await catalog.revise(
                actor, plugin.reference, revised, correlation_id=revision_correlation
            )
        revised = replace(
            revised,
            variables=(
                replace(
                    revised_definition,
                    reference=replace(definition.reference, version="v2"),
                ),
            ),
        )
        assert await catalog.revise(
            actor, plugin.reference, revised, correlation_id=revision_correlation
        )
        assert not await catalog.revise(
            actor, plugin.reference, revised, correlation_id=revision_correlation
        )
        target = PluginReference(uuid4(), "v1")
        with pytest.raises(PluginRevisionError, match="distinct plugin identity"):
            await catalog.duplicate(
                actor,
                plugin.reference,
                revised.reference,
                name="Copied",
                correlation_id=revision_correlation,
            )
        assert await catalog.duplicate(
            actor,
            revised.reference,
            target,
            name="Copied",
            correlation_id=revision_correlation,
        )
        assert await store.get(plugin.reference) == plugin
        assert await store.get(revised.reference) == revised
        assert await store.get(target) == replace(
            revised, reference=target, name="Copied"
        )
        assert await store.available() == (dependency,)

        revision_events = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(security_audit_events.c.correlation_id == revision_correlation)
        )
        assert sorted(tuple(row) for row in revision_events) == sorted(
            [
                (SecurityAction.REVISE_PLUGIN, AuditOutcome.DENIED),
                (SecurityAction.REVISE_PLUGIN, AuditOutcome.APPROVED),
                (SecurityAction.DUPLICATE_PLUGIN, AuditOutcome.APPROVED),
            ]
        )

    _run_live_case(scenario)


def test_live_variable_claim_migration_preserves_registered_definitions() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        definition = VariableDefinition(
            VariableDefinitionRef(VariableId(uuid4()), "v1"),
            "Fixture",
            "Definition fixture",
            ValueKind.DECIMAL,
            minimum_value=Decimal("1E-150000"),
        )
        original = PluginManifest(
            PluginReference(uuid4(), "v1"),
            "Original",
            "Original fixture",
            PluginCategory.DOMAIN,
            (definition,),
        )
        await connection.execute(
            text(
                "INSERT INTO plugin_versions (plugin_id, version, payload) VALUES (:id, :version, :payload)"
            ),
            {
                "id": original.reference.id,
                "version": original.reference.version,
                "payload": export_plugin_manifest(original),
            },
        )
        await connection.run_sync(_upgrade, "0021")
        store = PostgreSQLPluginCatalog(connection)
        candidate = replace(
            original,
            reference=PluginReference(uuid4(), "v1"),
            variables=(replace(definition, minimum_value=Decimal("2E-150000")),),
        )
        event = SecurityAuditEvent(
            uuid4(),
            datetime.now(UTC),
            SecurityAction.REGISTER_PLUGIN,
            AuditOutcome.APPROVED,
            uuid4(),
            Principal(uuid4(), PrincipalKind.USER),
            candidate.reference.id,
        )
        with pytest.raises(PersistenceConstraintViolation, match="Variable version"):
            await store.register(candidate, event)
        assert await store.get(original.reference) == original
        assert await store.get(candidate.reference) is None
        assert await store.register(replace(candidate, variables=(definition,)), event)

    _run_live_case(scenario, revision="0020")


def test_live_extraction_profile_versions_are_immutable_and_audited() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        store = PostgreSQLExtractionProfiles(connection)
        audit = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        actor = Principal(uuid4(), PrincipalKind.USER)
        reader = Principal(uuid4(), PrincipalKind.USER)
        author_role = Role(
            "profile-author-fixture", frozenset({SAVE_EXTRACTION_PROFILE})
        )
        reader_role = Role(
            "profile-reader-fixture", frozenset({READ_EXTRACTION_PROFILE})
        )
        for principal, role in ((actor, author_role), (reader, reader_role)):
            assert await grants.grant(
                RoleGrant(principal, role.name, AccessScope(ScopeKind.PLATFORM)),
                actor=actor,
                correlation_id=uuid4(),
            )
        editor_role = Role(
            "profile-editor-fixture",
            frozenset(
                {
                    READ_EXTRACTION_PROFILE,
                    REVISE_EXTRACTION_PROFILE,
                    DUPLICATE_EXTRACTION_PROFILE,
                }
            ),
        )
        editor = Principal(uuid4(), PrincipalKind.USER)
        assert await grants.grant(
            RoleGrant(editor, editor_role.name, AccessScope(ScopeKind.PLATFORM)),
            actor=actor,
            correlation_id=uuid4(),
        )
        profiles = ExtractionProfiles(
            AuthorizationService((author_role, reader_role, editor_role), grants),
            store,
            audit,
        )
        profile = ExtractionProfile(
            uuid4(),
            "v1",
            "Fixture",
            "Profile fixture",
            frozenset({PluginReference(uuid4(), "v2"), PluginReference(uuid4(), "v1")}),
            frozenset({VariableId(uuid4())}),
        )
        newer = replace(profile, version="v2", excluded_variables=frozenset())
        correlation = uuid4()
        documents = ExtractionProfileDocuments(profiles)
        payload = export_extraction_profile(profile)
        with pytest.raises(AuthorizationDenied):
            await documents.import_profile(
                reader,
                BytesIO(payload),
                input_format=DefinitionInputFormat.JSON,
                correlation_id=correlation,
            )
        assert (
            await profiles.get(
                reader, profile.id, profile.version, correlation_id=correlation
            )
            is None
        )
        assert await documents.import_profile(
            actor,
            BytesIO(payload),
            input_format=DefinitionInputFormat.JSON,
            correlation_id=correlation,
        )
        reference = ExtractionProfileReference(profile.id, profile.version)
        assert (
            await documents.export_profile(
                reader, reference, correlation_id=correlation
            )
            == payload
        )
        assert not await profiles.save(actor, profile, correlation_id=correlation)
        assert await profiles.save(actor, newer, correlation_id=correlation)
        with pytest.raises(PersistenceConstraintViolation):
            await profiles.save(
                actor, replace(profile, name="Conflicting"), correlation_id=correlation
            )
        with pytest.raises(AuthorizationDenied):
            await documents.export_profile(actor, reference, correlation_id=correlation)
        for expected in (profile, newer):
            assert (
                await profiles.get(
                    reader, expected.id, expected.version, correlation_id=correlation
                )
                == expected
            )

        events = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(security_audit_events.c.correlation_id == correlation)
        )
        assert sorted(tuple(row) for row in events) == sorted(
            [
                (SecurityAction.SAVE_EXTRACTION_PROFILE, AuditOutcome.DENIED),
                (SecurityAction.SAVE_EXTRACTION_PROFILE, AuditOutcome.APPROVED),
                (SecurityAction.SAVE_EXTRACTION_PROFILE, AuditOutcome.APPROVED),
                (SecurityAction.READ_EXTRACTION_PROFILE, AuditOutcome.DENIED),
            ]
        )
        pending = replace(profile, version="v3")
        duplicate_event = SecurityAuditEvent(
            uuid4(),
            datetime.now(UTC),
            SecurityAction.SAVE_EXTRACTION_PROFILE,
            AuditOutcome.APPROVED,
            correlation,
            actor,
            profile.id,
        )
        await audit.append(duplicate_event)
        with pytest.raises(PersistenceUnavailable):
            await store.save(pending, duplicate_event)
        assert await store.get(pending.id, pending.version) is None

        changes = uuid4()
        revised = replace(profile, version="v4", description="Revised fixture")
        with pytest.raises(ExtractionProfileChangeError, match="new version"):
            await profiles.revise(editor, reference, profile, correlation_id=changes)
        with pytest.raises(AuthorizationDenied):
            await profiles.revise(actor, reference, revised, correlation_id=changes)
        assert await profiles.revise(editor, reference, revised, correlation_id=changes)
        assert not await profiles.revise(
            editor, reference, revised, correlation_id=changes
        )
        target = ExtractionProfileReference(uuid4(), "v1")
        source = ExtractionProfileReference(revised.id, revised.version)
        assert await profiles.duplicate(
            editor, source, target, name="Copy", correlation_id=changes
        )
        assert await store.get(profile.id, profile.version) == profile
        assert await store.get(target.id, target.version) == replace(
            revised, id=target.id, version=target.version, name="Copy"
        )
        change_events = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(security_audit_events.c.correlation_id == changes)
        )
        assert sorted(tuple(row) for row in change_events) == sorted(
            [
                (SecurityAction.REVISE_EXTRACTION_PROFILE, AuditOutcome.DENIED),
                (SecurityAction.REVISE_EXTRACTION_PROFILE, AuditOutcome.APPROVED),
                (SecurityAction.DUPLICATE_EXTRACTION_PROFILE, AuditOutcome.APPROVED),
            ]
        )

    _run_live_case(scenario)


def test_live_schema_snapshot_is_immutable_and_project_scoped() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        now = datetime.now(UTC)
        project = Project(ProjectId(uuid4()), "Schema fixture", now, now)
        other = replace(project, id=ProjectId(uuid4()))
        persistence = PostgreSQLProjectPersistence(connection)
        entity = Entity(EntityId(uuid4()), project.id, "Fixture", "region", now, now)
        foreign = replace(entity, id=EntityId(uuid4()), project_id=other.id)
        async with persistence.transaction() as work:
            await work.projects.add(project)
            await work.projects.add(other)
            await work.entities.add(entity)
            await work.entities.add(foreign)
        name = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(name, str)
        storage = await open_postgresql_configuration_storage(
            connection, schema=name, revision=_migration_head()
        )
        store = storage.schemas
        audit = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        actor = Principal(uuid4(), PrincipalKind.USER)
        role = Role(
            "schema-snapshot-fixture",
            frozenset(
                {
                    SAVE_SCHEMA_SNAPSHOT,
                    READ_DEFAULT_EXTRACTION_PROFILE,
                    SET_DEFAULT_EXTRACTION_PROFILE,
                    READ_SCHEMA_SNAPSHOT,
                    PREPARE_EXTRACTION,
                    CAPTURE_EXTRACTION_CONFIGURATION,
                    READ_EXTRACTION_CONFIGURATION,
                }
            ),
        )
        assert await grants.grant(
            RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)),
            actor=actor,
            correlation_id=uuid4(),
        )
        snapshots = SchemaSnapshots(AuthorizationService((role,), grants), store, audit)
        definition = VariableDefinition(
            VariableDefinitionRef(VariableId(uuid4()), "v1"),
            "Fixture",
            "Fixture value",
            ValueKind.DECIMAL,
            minimum_value=Decimal("0.1000000000000000001"),
        )
        extra_definition = replace(
            definition,
            reference=VariableDefinitionRef(VariableId(uuid4()), "v1"),
            name="Extra fixture",
        )
        plugin = PluginManifest(
            PluginReference(uuid4(), "v1"),
            "Fixture",
            "Fixture plugin",
            PluginCategory.DOMAIN,
            (definition, extra_definition),
        )
        dependency = replace(
            plugin,
            reference=PluginReference(uuid4(), "v1"),
            category=PluginCategory.CORE,
        )
        plugin = replace(plugin, dependencies=(dependency.reference,))
        plugin_store = storage.plugins
        plugin_role = Role(
            "preflight-catalog-fixture",
            frozenset(
                {
                    REGISTER_PLUGIN,
                    ACTIVATE_PLUGIN,
                    DEACTIVATE_PLUGIN,
                    SAVE_EXTRACTION_PROFILE,
                    READ_EXTRACTION_PROFILE,
                }
            ),
        )
        assert await grants.grant(
            RoleGrant(actor, plugin_role.name, AccessScope(ScopeKind.PLATFORM)),
            actor=actor,
            correlation_id=uuid4(),
        )
        catalog = PluginCatalogAdministration(
            AuthorizationService((plugin_role,), grants),
            plugin_store,
            audit,
            framework_version="v1",
        )
        for entry in (dependency, plugin):
            assert await catalog.register(actor, entry, correlation_id=uuid4())
            assert await catalog.set_active(
                actor, entry.reference, active=True, correlation_id=uuid4()
            )
        profile = ExtractionProfile(
            uuid4(), "v1", "Fixture", "Fixture profile", frozenset({plugin.reference})
        )
        profile_store = storage.profiles
        profiles = ExtractionProfiles(
            AuthorizationService((plugin_role,), grants),
            profile_store,
            audit,
        )
        assert await profiles.save(actor, profile, correlation_id=uuid4())
        assert await profiles.save(
            actor,
            replace(profile, version="v2", plugins=frozenset({dependency.reference})),
            correlation_id=uuid4(),
        )
        profile_reference = ExtractionProfileReference(profile.id, profile.version)
        schema = compile_schema(
            profile, ExecutionSelection(), (plugin, dependency), framework_version="v1"
        )
        correlation = uuid4()
        compatibility = ExtractionProfileCompatibility(
            profiles, plugin_store, framework_version="v1"
        )
        assert (
            await compatibility.validate(
                actor, profile_reference, correlation_id=correlation
            )
            == schema
        )
        selection = ExecutionSelection(
            exclude_variables=frozenset({extra_definition.reference.variable_id}),
        )
        customized = ExtractionProfileReference(uuid4(), "v1")
        selection_correlation = uuid4()
        for expected_creation in (True, False):
            assert (
                await compatibility.save_selection(
                    actor,
                    profile_reference,
                    selection,
                    customized,
                    name="Customized",
                    description="Reusable selection fixture",
                    correlation_id=selection_correlation,
                )
                is expected_creation
            )
        assert await compatibility.validate(
            actor, customized, correlation_id=selection_correlation
        ) == compile_schema(
            profile, selection, (plugin, dependency), framework_version="v1"
        )
        assert await profile_store.get(profile.id, profile.version) == profile
        invalid = ExtractionProfileReference(uuid4(), "v1")
        with pytest.raises(SchemaCompilationError):
            await compatibility.save_selection(
                actor,
                profile_reference,
                ExecutionSelection(
                    exclude_variables=frozenset(
                        {
                            definition.reference.variable_id,
                            extra_definition.reference.variable_id,
                        }
                    )
                ),
                invalid,
                name="Invalid",
                description="Empty selection",
                correlation_id=selection_correlation,
            )
        assert await profile_store.get(invalid.id, invalid.version) is None
        profile_defaults = ProjectProfileDefaults(
            AuthorizationService((role,), grants), profile_store, audit, compatibility
        )
        default_correlation = uuid4()
        newer_reference = replace(profile_reference, version="v2")
        assert (
            await profile_defaults.get(
                actor, project.id, correlation_id=default_correlation
            )
            is None
        )
        with pytest.raises(AuthorizationDenied):
            await profile_defaults.set(
                actor,
                other.id,
                newer_reference,
                expected=None,
                correlation_id=default_correlation,
            )
        assert await profile_store.get_default(other.id) is None
        assert await profile_defaults.set(
            actor,
            project.id,
            newer_reference,
            expected=None,
            correlation_id=default_correlation,
        )
        with pytest.raises(PersistenceConstraintViolation, match="default changed"):
            await profile_defaults.set(
                actor,
                project.id,
                profile_reference,
                expected=None,
                correlation_id=default_correlation,
            )
        assert await profile_defaults.set(
            actor,
            project.id,
            profile_reference,
            expected=newer_reference,
            correlation_id=default_correlation,
        )
        assert not await profile_defaults.set(
            actor,
            project.id,
            profile_reference,
            expected=newer_reference,
            correlation_id=default_correlation,
        )
        assert (
            await profile_defaults.get(
                actor, project.id, correlation_id=default_correlation
            )
            == profile_reference
        )
        default_events = await connection.execute(
            select(security_audit_events.c.outcome).where(
                security_audit_events.c.action
                == SecurityAction.SET_DEFAULT_EXTRACTION_PROFILE.value,
                security_audit_events.c.correlation_id == default_correlation,
            )
        )
        assert sorted(default_events.scalars()) == sorted(
            [
                AuditOutcome.DENIED,
                AuditOutcome.APPROVED,
                AuditOutcome.APPROVED,
            ]
        )
        preflight = ExecutionPreflight(
            AuthorizationService((role,), grants),
            persistence,
            audit,
            plugin_store,
            profiles,
            profile_defaults,
            framework_version="v1",
        )
        defaults = {ConfigurationLayer.SYSTEM: ExecutionLimits(1000, 2, 100)}
        restrictions = {LimitAuthority.PROJECT: ExecutionLimits(1500, 2, 150)}
        execution_selection = ExecutionSelection(
            plugins=profile.plugins,
            include_variables=frozenset({definition.reference.variable_id}),
        )
        prepared = await preflight.prepare(
            actor,
            project.id,
            frozenset({entity.id}),
            profile_reference,
            execution_selection,
            defaults=defaults,
            restrictions=restrictions,
            correlation_id=correlation,
        )
        assert prepared.schema == schema and prepared.entity_ids == (entity.id,)
        assert prepared.profile_version == profile.version
        assert [limit.value for limit in prepared.limits] == [1000, 2, 100]
        report = await preflight.assess(
            actor,
            project.id,
            frozenset({entity.id}),
            profile_reference,
            execution_selection,
            defaults=defaults,
            restrictions=restrictions,
            correlation_id=correlation,
        )
        assert report.prepared == prepared
        assert [(item.severity, item.issue) for item in report.diagnostics] == [
            (
                PreflightSeverity.INFORMATION,
                PreflightReadinessIssue.LOCAL_VALIDATION_PASSED,
            ),
            (
                PreflightSeverity.WARNING,
                PreflightReadinessIssue.EXTERNAL_CHECKS_PENDING,
            ),
        ]
        blocked = await preflight.assess(
            actor,
            project.id,
            frozenset({entity.id}),
            profile_reference,
            execution_selection,
            defaults=defaults,
            restrictions={LimitAuthority.PROJECT: ExecutionLimits(500, 2, 100)},
            correlation_id=correlation,
        )
        assert blocked.prepared is None
        assert len(blocked.diagnostics) == 1
        diagnostic = blocked.diagnostics[0]
        assert (diagnostic.severity, diagnostic.issue) == (
            PreflightSeverity.BLOCKING,
            PreflightReadinessIssue.LIMIT_EXCEEDED,
        )
        assert diagnostic.limit is prepared.limits[0].field
        configurations = storage.configurations
        snapshot_id = SnapshotId(uuid4())
        preparation = ExecutionPreparation(
            AuthorizationService((role,), grants),
            preflight,
            snapshots,
            configurations,
            audit,
        )
        request = PreparationRequest(
            project.id,
            frozenset({entity.id}),
            profile_reference,
            execution_selection,
        )
        denied_actor = Principal(uuid4(), PrincipalKind.USER)
        denied_correlation = uuid4()
        with pytest.raises(AuthorizationDenied):
            await preparation.capture(
                denied_actor,
                snapshot_id,
                request,
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=denied_correlation,
            )
        denied_event = await connection.scalar(
            select(security_audit_events.c.action).where(
                security_audit_events.c.correlation_id == denied_correlation,
                security_audit_events.c.outcome == AuditOutcome.DENIED.value,
            )
        )
        assert denied_event == SecurityAction.CAPTURE_EXTRACTION_CONFIGURATION.value
        assert await store.get(project.id, schema.integrity_id) is None
        project_actor = Principal(uuid4(), PrincipalKind.USER)
        assert await grants.grant(
            RoleGrant(
                project_actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)
            ),
            actor=actor,
            correlation_id=uuid4(),
        )
        profile_denial = uuid4()
        with pytest.raises(AuthorizationDenied):
            await preparation.capture(
                project_actor,
                snapshot_id,
                request,
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=profile_denial,
            )
        assert (
            await connection.scalar(
                select(security_audit_events.c.action).where(
                    security_audit_events.c.correlation_id == profile_denial,
                    security_audit_events.c.outcome == AuditOutcome.DENIED.value,
                )
            )
            == SecurityAction.READ_EXTRACTION_PROFILE.value
        )
        with pytest.raises(ExtractionPreflightError) as missing_profile:
            await preparation.capture(
                actor,
                snapshot_id,
                replace(
                    request, profile=replace(profile_reference, version="unregistered")
                ),
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=correlation,
            )
        assert missing_profile.value.issue is PreflightIssue.PROFILE_UNAVAILABLE
        assert await configurations.get(project.id, snapshot_id) is None
        assert await store.get(project.id, schema.integrity_id) is None
        with pytest.raises(ExtractionPreflightError) as refused_selection:
            await preparation.capture(
                actor,
                snapshot_id,
                replace(request, entity_ids=frozenset({entity.id, foreign.id})),
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=correlation,
            )
        assert refused_selection.value.issue is PreflightIssue.ENTITY_UNAVAILABLE
        assert await store.get(project.id, schema.integrity_id) is None
        assert await configurations.get(project.id, snapshot_id) is None
        for selected_request in (request, replace(request, profile=None)):
            assert (
                await preparation.capture(
                    actor,
                    snapshot_id,
                    selected_request,
                    defaults=defaults,
                    restrictions=restrictions,
                    correlation_id=correlation,
                )
                == prepared
            )
        with pytest.raises(PersistenceConstraintViolation):
            await preparation.capture(
                actor,
                snapshot_id,
                replace(request, selection=ExecutionSelection()),
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=correlation,
            )
        legacy_id = SnapshotId(uuid4())
        legacy_prepared = replace(prepared, selection=None)
        assert await configurations.capture(
            legacy_id, legacy_prepared, actor=actor, correlation_id=uuid4()
        )
        assert await configurations.get(project.id, legacy_id) == legacy_prepared
        assert not await snapshots.save(
            actor, project.id, schema, correlation_id=correlation
        )
        assert not await configurations.capture(
            snapshot_id, prepared, actor=actor, correlation_id=correlation
        )
        with pytest.raises(PersistenceConstraintViolation):
            await configurations.capture(
                snapshot_id,
                replace(prepared, profile_version="v2"),
                actor=actor,
                correlation_id=correlation,
            )
        with pytest.raises(PersistenceUnavailable):
            await configurations.capture(
                SnapshotId(uuid4()),
                replace(prepared, entity_ids=(foreign.id,)),
                actor=actor,
                correlation_id=correlation,
            )
        capture_events = await connection.scalar(
            select(func.count())
            .select_from(security_audit_events)
            .where(
                security_audit_events.c.action
                == SecurityAction.CAPTURE_EXTRACTION_CONFIGURATION.value,
                security_audit_events.c.correlation_id == correlation,
            )
        )
        assert capture_events == 1
        assert await catalog.set_active(
            actor, dependency.reference, active=False, correlation_id=uuid4()
        )
        with pytest.raises(PluginResolutionError) as incompatible_profile:
            await compatibility.validate(
                actor, profile_reference, correlation_id=correlation
            )
        assert incompatible_profile.value.issue is PluginResolutionIssue.MISSING_PLUGIN
        unavailable = await preflight.assess(
            actor,
            project.id,
            frozenset({entity.id}),
            profile_reference,
            execution_selection,
            defaults=defaults,
            restrictions=restrictions,
            correlation_id=correlation,
        )
        assert unavailable.prepared is None
        assert unavailable.diagnostics[0].issue is PluginResolutionIssue.MISSING_PLUGIN
        assert unavailable.diagnostics[0].severity is PreflightSeverity.BLOCKING
        unavailable_snapshot = SnapshotId(uuid4())
        with pytest.raises(PluginResolutionError) as missing_dependency:
            await preparation.capture(
                actor,
                unavailable_snapshot,
                request,
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=correlation,
            )
        assert missing_dependency.value.issue is PluginResolutionIssue.MISSING_PLUGIN
        assert await configurations.get(project.id, unavailable_snapshot) is None
        review = ExecutionConfigurationReview(
            AuthorizationService((role,), grants), configurations, audit
        )
        recovered = await review.get(
            actor, project.id, snapshot_id, correlation_id=correlation
        )
        assert recovered == prepared
        assert recovered is not None and recovered.selection is not None
        assert recovered.selection.plugins == profile.plugins
        assert recovered.selection.overrides == execution_selection
        assert await configurations.get(other.id, snapshot_id) is None
        with pytest.raises(AuthorizationDenied):
            await review.get(actor, other.id, snapshot_id, correlation_id=correlation)

        assert (
            await snapshots.get(
                actor, project.id, schema.integrity_id, correlation_id=correlation
            )
            == schema
        )
        assert await store.get(other.id, schema.integrity_id) is None
        with pytest.raises(AuthorizationDenied):
            await snapshots.get(
                actor, other.id, schema.integrity_id, correlation_id=correlation
            )

        with pytest.raises(IntegrityError) as rejected:
            async with connection.begin_nested():
                await connection.execute(
                    text(
                        "INSERT INTO extraction_schema_snapshots "
                        "(project_id, integrity_id, payload) VALUES (:project, :digest, :payload)"
                    ),
                    {
                        "project": other.id,
                        "digest": schema.integrity_id,
                        "payload": b"altered",
                    },
                )
        assert isinstance(rejected.value.orig, psycopg.errors.CheckViolation)

        result = await connection.execute(
            select(
                security_audit_events.c.action, security_audit_events.c.outcome
            ).where(security_audit_events.c.correlation_id == correlation)
        )
        assert [tuple(row) for row in result].count(
            ("save_schema_snapshot", "approved")
        ) == 1

    _run_live_case(scenario)


def test_live_configuration_runtime_discovers_plugins_at_startup(
    tmp_path: Path,
) -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        actor = Principal(uuid4(), PrincipalKind.USER)
        role = Role(
            "startup-discovery-fixture", frozenset({REGISTER_PLUGIN, ACTIVATE_PLUGIN})
        )
        grants = PostgreSQLRoleGrantStore(connection)
        assert await grants.grant(
            RoleGrant(actor, role.name, AccessScope(ScopeKind.PLATFORM)),
            actor=actor,
            correlation_id=uuid4(),
        )
        authorization = AuthorizationService((role,), grants)
        definition = VariableDefinition(
            VariableDefinitionRef(VariableId(uuid4()), "v1"),
            "Fixture",
            "Startup fixture",
            ValueKind.DECIMAL,
        )
        manifest = PluginManifest(
            PluginReference(uuid4(), "v1"),
            "Startup fixture",
            "Declarative startup fixture",
            PluginCategory.DOMAIN,
            (definition,),
        )
        (tmp_path / "plugin.json").write_bytes(export_plugin_manifest(manifest))
        store = PostgreSQLPluginCatalog(connection)
        startup = StartupPluginDiscovery((tmp_path,), actor, uuid4())
        revision = _migration_head()
        with pytest.raises(PostgreSQLNotReady):
            await open_postgresql_configuration_runtime(
                connection,
                authorization,
                schema=schema,
                revision="0020",
                framework_version="v1",
                discovery=startup,
            )
        assert await store.get(manifest.reference) is None
        with pytest.raises(AuthorizationDenied):
            await open_postgresql_configuration_runtime(
                connection,
                authorization,
                schema=schema,
                revision=revision,
                framework_version="v1",
                discovery=replace(
                    startup, actor=Principal(uuid4(), PrincipalKind.USER)
                ),
            )
        assert await store.get(manifest.reference) is None
        for expected in (
            PluginDiscoveryOutcome.REGISTERED,
            PluginDiscoveryOutcome.EXISTING,
        ):
            runtime = await open_postgresql_configuration_runtime(
                connection,
                authorization,
                schema=schema,
                revision=revision,
                framework_version="v1",
                discovery=startup,
            )
            assert len(runtime.discovery_results) == 1
            assert runtime.discovery_results[0].outcome is expected
            assert runtime.discovery_results[0].reference == manifest.reference
        assert await store.get(manifest.reference) == manifest
        assert await store.available() == ()

    _run_live_case(scenario)


def test_live_configuration_storage_requires_workload_privileges() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        revision = _migration_head()
        with pytest.raises(PostgreSQLNotReady) as stale:
            await open_postgresql_configuration_storage(
                connection, schema=schema, revision="0020"
            )
        assert stale.value.issue is ReadinessIssue.REVISION_MISMATCH

        runtime_role = "extractflowia_configuration_" + uuid4().hex
        await connection.execute(text(f'CREATE ROLE "{runtime_role}" NOLOGIN'))
        await connection.execute(
            text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{runtime_role}"')
        )
        permissions = (
            ("SELECT", "alembic_version, entities"),
            ("SELECT, UPDATE", "projects"),
            ("SELECT, INSERT, UPDATE", "plugin_versions, project_profile_defaults"),
            (
                "SELECT, INSERT",
                "variable_definition_claims, extraction_profiles, extraction_schema_snapshots, "
                "execution_configurations, execution_configuration_entities",
            ),
        )
        for privileges, tables in permissions:
            await connection.execute(
                text(f'GRANT {privileges} ON {tables} TO "{runtime_role}"')
            )
        await connection.execute(text(f'SET LOCAL ROLE "{runtime_role}"'))
        with pytest.raises(PostgreSQLNotReady) as missing:
            await open_postgresql_configuration_storage(
                connection, schema=schema, revision=revision
            )
        assert missing.value.issue is ReadinessIssue.PRIVILEGE_MISSING
        await connection.execute(text("RESET ROLE"))
        await connection.execute(
            text(f'GRANT INSERT ON security_audit_events TO "{runtime_role}"')
        )
        await connection.execute(text(f'SET LOCAL ROLE "{runtime_role}"'))
        storage = await open_postgresql_configuration_storage(
            connection, schema=schema, revision=revision
        )
        assert await storage.plugins.available() == ()
        assert await storage.profiles.get(uuid4(), "v1") is None
        profile = ExtractionProfile(
            uuid4(), "v1", "Fixture", "Restricted runtime fixture", frozenset()
        )
        event = SecurityAuditEvent(
            uuid4(),
            datetime.now(UTC),
            SecurityAction.SAVE_EXTRACTION_PROFILE,
            AuditOutcome.APPROVED,
            uuid4(),
            Principal(uuid4(), PrincipalKind.USER),
            profile.id,
        )
        assert await storage.profiles.save(profile, event)
        assert await storage.profiles.get(profile.id, profile.version) == profile

    _run_live_case(scenario)


def test_live_research_storage_works_without_migration_privileges() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        runtime_role = "extractflowia_case_role_" + uuid4().hex
        await connection.execute(text(f'CREATE ROLE "{runtime_role}" NOLOGIN'))
        await connection.execute(
            text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{runtime_role}"')
        )
        grants = (
            ("SELECT", "alembic_version, artifact_purges"),
            ("SELECT, INSERT", "projects, entities, variable_results"),
            ("INSERT", "entity_external_identities"),
            ("SELECT, INSERT, UPDATE", "artifact_records"),
        )
        for privileges, tables in grants:
            await connection.execute(
                text(f'GRANT {privileges} ON TABLE {tables} TO "{runtime_role}"')
            )
        await connection.execute(text(f'SET LOCAL ROLE "{runtime_role}"'))

        head = _migration_head()
        projects = await PostgreSQLProjectPersistence.open(
            connection, schema=schema, revision=head
        )
        results = await PostgreSQLVariableResultRepository.open(
            connection, schema=schema, revision=head
        )
        artifacts = await PostgreSQLArtifactCatalog.open(
            connection, schema=schema, revision=head
        )

        for statement in (
            "ALTER TABLE projects ADD COLUMN fixture_forbidden INTEGER",
            "SELECT credential_id FROM credential_versions",
            "DELETE FROM projects",
        ):
            with pytest.raises(ProgrammingError) as rejected:
                async with connection.begin_nested():
                    await connection.execute(text(statement))
            assert isinstance(rejected.value.orig, psycopg.errors.InsufficientPrivilege)

        now = datetime.now(UTC)
        project = Project(ProjectId(uuid4()), "Least privilege fixture", now, now)
        entity = Entity(EntityId(uuid4()), project.id, "Fixture", "region", now, now)
        async with projects.transaction() as work:
            await work.projects.add(project)
            await work.entities.add(entity)
        result = VariableResult(
            VariableResultId(uuid4()),
            entity.id,
            VariableDefinitionRef(VariableId(uuid4()), "v1"),
            ExecutionId(uuid4()),
            ObservationContext(),
            ValueKind.DECIMAL,
            ResultStatus(Availability.UNKNOWN, ProcessingStatus.COMPLETED),
        )
        await results.add(project.id, result)
        assert await results.get(project.id, result.id) == result

        artifact = ArtifactRecord(
            ArtifactId(uuid4()),
            project.id,
            ArtifactKind.REPORT,
            "text/plain",
            "fixture",
            now,
        )
        await artifacts.stage(artifact)
        reference = ArtifactReference(artifact.id, 0, sha256(b"").hexdigest())
        assert await artifacts.confirm(project.id, reference)
        page = await artifacts.inventory(project.id, "fixture", limit=1)
        assert len(page.items) == 1 and page.items[0].record.reference == reference

    _run_live_case(scenario)


def test_live_postgresql_credential_metadata_transitions_are_audited() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        historical_id = uuid4()
        await connection.execute(
            text("""
                INSERT INTO security_audit_events
                    (id, occurred_at, action, outcome, correlation_id)
                VALUES (:id, statement_timestamp(), 'authenticate', 'approved', :correlation)
            """),
            {"id": historical_id, "correlation": uuid4()},
        )
        await connection.run_sync(_upgrade)
        historical = (
            await connection.execute(
                select(
                    security_audit_events.c.action,
                    security_audit_events.c.credential_version,
                    security_audit_events.c.previous_credential_version,
                ).where(security_audit_events.c.id == historical_id)
            )
        ).one()
        assert tuple(historical) == (SecurityAction.AUTHENTICATE.value, None, None)
        store = await PostgreSQLCredentialMetadataStore.open(
            connection, schema=schema, revision=_migration_head()
        )
        now = datetime.now(UTC)
        staged = CredentialMetadata(
            CredentialReference(CredentialId(uuid4()), 1),
            CredentialCategory.DATABASE,
            "fixture-profile",
            SecretLocator(ENVIRONMENT_PROVIDER, "fixture-reference"),
            status=CredentialStatus.STAGED,
            registered_at=now,
        )
        actor = Principal(uuid4(), PrincipalKind.USER)
        correlation = uuid4()
        await store.stage(staged, actor=actor, correlation_id=correlation)
        assert await store.get(staged.reference) == staged
        with pytest.raises(PersistenceConstraintViolation):
            await store.stage(staged, actor=actor, correlation_id=correlation)
        with pytest.raises(ValueError, match="validated"):
            await store.activate(staged, now, actor=actor, correlation_id=correlation)

        register_event = await connection.scalar(
            select(security_audit_events.c.id).where(
                security_audit_events.c.correlation_id == correlation
            )
        )
        assert register_event is not None
        with patch(
            "extractflowia.adapters.postgresql.credentials.uuid4",
            return_value=register_event,
        ):
            with pytest.raises(PersistenceUnavailable):
                await store.record_validation(
                    staged, now, actor=actor, correlation_id=correlation
                )
        assert await store.get(staged.reference) == staged

        assert await store.record_validation(
            staged, now, actor=actor, correlation_id=correlation
        )
        validated = staged.record_validation(now)
        assert await store.activate(
            validated, now, actor=actor, correlation_id=correlation
        )
        active = validated.activate(now)
        assert await store.get(staged.reference) == active
        replacement = active.stage_replacement(
            SecretLocator(ENVIRONMENT_PROVIDER, "replacement"), now
        )
        await store.stage(replacement, actor=actor, correlation_id=correlation)
        assert await store.revoke(
            replacement, now, actor=actor, correlation_id=correlation
        )
        assert not await store.record_validation(
            replacement, now, actor=actor, correlation_id=correlation
        )
        assert await store.get(replacement.reference) == replacement.revoke(now)
        assert await store.get(staged.reference) == active

        case_time = now + timedelta(seconds=1)
        candidate = replace(
            active.stage_replacement(
                SecretLocator(ENVIRONMENT_PROVIDER, "second-attempt"), now
            ),
            reference=replace(replacement.reference, version=3),
        )
        await store.stage(candidate, actor=actor, correlation_id=correlation)
        assert await store.record_validation(
            candidate, now, actor=actor, correlation_id=correlation
        )
        stale = candidate.record_validation(now)
        assert await store.record_validation(
            stale, case_time, actor=actor, correlation_id=correlation
        )
        proposed = candidate.record_validation(case_time)
        assert not await store.rotate(
            active, stale, case_time, actor=actor, correlation_id=correlation
        )
        assert await store.get(active.reference) == active
        assert await store.get(proposed.reference) == proposed

        with patch(
            "extractflowia.adapters.postgresql.credentials.uuid4",
            return_value=register_event,
        ):
            with pytest.raises(PersistenceUnavailable):
                await store.rotate(
                    active, proposed, case_time, actor=actor, correlation_id=correlation
                )
        assert await store.get(active.reference) == active
        assert await store.get(proposed.reference) == proposed
        assert await store.rotate(
            active, proposed, case_time, actor=actor, correlation_id=correlation
        )
        assert not await store.rotate(
            active, proposed, case_time, actor=actor, correlation_id=correlation
        )
        assert await store.get(active.reference) == active.revoke(case_time)
        assert await store.get(proposed.reference) == proposed.activate(case_time)
        assert await store.get_active(staged.reference.id) == proposed.activate(
            case_time
        )
        async with connection.begin_nested() as duplicate_case:
            another = replace(
                candidate, reference=replace(candidate.reference, version=4)
            )
            await store.stage(another, actor=actor, correlation_id=correlation)
            assert await store.record_validation(
                another, now, actor=actor, correlation_id=correlation
            )
            assert await store.activate(
                another.record_validation(now),
                now,
                actor=actor,
                correlation_id=correlation,
            )
            with pytest.raises(PersistenceUnavailable, match="could not be read"):
                await store.get_active(staged.reference.id)
            await duplicate_case.rollback()

        rotations = await connection.execute(
            select(
                security_audit_events.c.credential_version,
                security_audit_events.c.previous_credential_version,
            ).where(
                security_audit_events.c.correlation_id == correlation,
                security_audit_events.c.action
                == SecurityAction.ROTATE_CREDENTIAL.value,
            )
        )
        assert [tuple(row) for row in rotations] == [(3, 1)]

        actions: ScalarResult[str] = await connection.scalars(
            select(security_audit_events.c.action).where(
                security_audit_events.c.correlation_id == correlation,
                security_audit_events.c.resource_id == staged.reference.id,
                security_audit_events.c.actor_id == actor.id,
            )
        )
        assert sorted(actions) == sorted(
            [
                SecurityAction.REGISTER_CREDENTIAL,
                SecurityAction.VALIDATE_CREDENTIAL,
                SecurityAction.ACTIVATE_CREDENTIAL,
                SecurityAction.REGISTER_CREDENTIAL,
                SecurityAction.REVOKE_CREDENTIAL,
                SecurityAction.REGISTER_CREDENTIAL,
                SecurityAction.VALIDATE_CREDENTIAL,
                SecurityAction.VALIDATE_CREDENTIAL,
                SecurityAction.ROTATE_CREDENTIAL,
            ]
        )

    _run_live_case(scenario, revision="0012")


def test_live_credential_administration_checks_each_permission() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        store = PostgreSQLCredentialMetadataStore(connection)
        audit = PostgreSQLSecurityStore(connection)
        admin = Principal(uuid4(), PrincipalKind.USER)
        validator_only = Principal(uuid4(), PrincipalKind.USER)
        platform = AccessScope(ScopeKind.PLATFORM)
        manager = Role(
            "credential-admin-fixture",
            frozenset(
                {
                    REGISTER_CREDENTIAL,
                    VALIDATE_CREDENTIAL_METADATA,
                    ACTIVATE_CREDENTIAL,
                    DISABLE_CREDENTIAL,
                    REVOKE_CREDENTIAL,
                    ROTATE_CREDENTIAL,
                }
            ),
        )
        validator_role = Role(
            "credential-validator-fixture", frozenset({VALIDATE_CREDENTIAL_METADATA})
        )
        grants = PostgreSQLRoleGrantStore(connection)
        for user, role in ((admin, manager), (validator_only, validator_role)):
            assert await grants.grant(
                RoleGrant(user, role.name, platform),
                actor=admin,
                correlation_id=uuid4(),
            )

        reference = CredentialReference(CredentialId(uuid4()), 1)
        staged = CredentialMetadata(
            reference,
            CredentialCategory.DATABASE,
            "fixture-service",
            SecretLocator(ENVIRONMENT_PROVIDER, "fixture-reference"),
            status=CredentialStatus.STAGED,
            registered_at=datetime.now(UTC),
        )
        reads: list[str] = []

        def read(name: str) -> str | None:
            reads.append(name)
            return "fixture value"

        async def validate(secret: SecretValue) -> bool:
            return secret.reveal() == b"fixture value"

        class SecretPolicy:
            async def allows(
                self, access: SecretAccess, credential: CredentialMetadata
            ) -> bool:
                return (
                    access.actor_id == str(validator_only.id)
                    and access.operation == VALIDATE_CREDENTIAL
                    and credential.reference == reference
                )

        provider = EnvironmentSecretProvider(
            {("fixture-reference", 1): "FIXTURE_SECRET"}, read
        )
        telemetry = TelemetryBuffer(1)
        administration = CredentialAdministration(
            AuthorizationService((manager, validator_role), grants),
            store,
            audit,
            SecretManager(store, SecretPolicy(), {ENVIRONMENT_PROVIDER: provider}),
            {(staged.category, staged.service_id): validate},
            telemetry=telemetry,
        )
        correlation = uuid4()
        with pytest.raises(AuthorizationDenied):
            await administration.stage(
                validator_only, staged, correlation_id=correlation
            )
        assert await store.get(reference) is None
        await administration.stage(admin, staged, correlation_id=correlation)
        assert await administration.validate(
            validator_only, reference, correlation_id=correlation
        )
        with pytest.raises(AuthorizationDenied):
            await administration.activate(
                validator_only, reference, correlation_id=correlation
            )
        prior_event = await connection.scalar(
            select(security_audit_events.c.id).where(
                security_audit_events.c.correlation_id == correlation,
                security_audit_events.c.action
                == SecurityAction.REGISTER_CREDENTIAL.value,
                security_audit_events.c.outcome == AuditOutcome.APPROVED.value,
            )
        )
        assert prior_event is not None
        with patch(
            "extractflowia.adapters.postgresql.credentials.uuid4",
            return_value=prior_event,
        ):
            with pytest.raises(PersistenceUnavailable):
                await administration.activate(
                    admin, reference, correlation_id=correlation
                )
        remaining = await store.get(reference)
        assert remaining is not None and remaining.status is CredentialStatus.STAGED
        assert telemetry.status.pending == 0

        assert await administration.activate(
            admin, reference, correlation_id=correlation
        )

        offered: list[OperationalEvent] = []

        class UnavailableDestination:
            async def write(self, event: OperationalEvent) -> None:
                offered.append(event)
                raise OSError("fixture telemetry destination unavailable")

        assert await telemetry.drain(UnavailableDestination(), max_events=1) == 0
        assert len(offered) == 1
        assert offered[0].type is OperationalEventType.CREDENTIAL_ACTIVATED
        assert offered[0].context.correlation_id == correlation
        assert telemetry.status.failed_delivery == 1
        assert telemetry.status.degraded
        activation_audit = await connection.scalar(
            select(security_audit_events.c.credential_version).where(
                security_audit_events.c.correlation_id == correlation,
                security_audit_events.c.action
                == SecurityAction.ACTIVATE_CREDENTIAL.value,
                security_audit_events.c.outcome == AuditOutcome.APPROVED.value,
            )
        )
        assert activation_audit == reference.version

        with pytest.raises(AuthorizationDenied):
            await administration.revoke(
                validator_only, reference, correlation_id=correlation
            )
        with pytest.raises(AuthorizationDenied):
            await administration.rotate(
                validator_only,
                reference,
                replace(reference, version=2),
                correlation_id=correlation,
            )
        with pytest.raises(AuthorizationDenied):
            await administration.disable(
                validator_only, reference, correlation_id=correlation
            )
        active = await store.get(reference)
        assert active is not None and active.status is CredentialStatus.ACTIVE
        assert await administration.disable(
            admin, reference, correlation_id=correlation
        )
        assert not await administration.disable(
            admin, reference, correlation_id=correlation
        )
        disabled = await store.get(reference)
        assert disabled is not None and disabled.status is CredentialStatus.DISABLED
        assert disabled.revoked_at is None
        assert await store.get_active(reference.id) is None
        assert await administration.revoke(admin, reference, correlation_id=correlation)
        revoked = await store.get(reference)
        assert revoked is not None and revoked.revoked_at is not None
        assert not await administration.disable(
            admin, reference, correlation_id=correlation
        )
        assert await store.get(reference) == revoked
        disabled_events = await connection.scalar(
            select(func.count())
            .select_from(security_audit_events)
            .where(
                security_audit_events.c.resource_id == reference.id,
                security_audit_events.c.credential_version == reference.version,
                security_audit_events.c.action
                == SecurityAction.DISABLE_CREDENTIAL.value,
                security_audit_events.c.outcome == AuditOutcome.APPROVED.value,
            )
        )
        assert disabled_events == 1
        assert reads == ["FIXTURE_SECRET"]

        result = await connection.execute(
            select(
                security_audit_events.c.action,
                security_audit_events.c.credential_version,
            ).where(
                security_audit_events.c.outcome == AuditOutcome.DENIED.value,
                security_audit_events.c.correlation_id == correlation,
                security_audit_events.c.resource_id == reference.id,
            )
        )
        denied = result.all()
        assert {row.credential_version for row in denied} == {1}
        assert sorted(row.action for row in denied) == sorted(
            [
                SecurityAction.REGISTER_CREDENTIAL,
                SecurityAction.ACTIVATE_CREDENTIAL,
                SecurityAction.DISABLE_CREDENTIAL,
                SecurityAction.REVOKE_CREDENTIAL,
                SecurityAction.ROTATE_CREDENTIAL,
            ]
        )

    _run_live_case(scenario)


def test_live_postgresql_pages_security_audit_only_for_authorized_reviewers() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        reader = await PostgreSQLSecurityAuditReader.open(
            connection, schema=schema, revision=_migration_head()
        )
        writer = PostgreSQLSecurityStore(connection)
        grants = PostgreSQLRoleGrantStore(connection)
        admin = Principal(uuid4(), PrincipalKind.USER)
        denied = Principal(uuid4(), PrincipalKind.USER)
        role = Role("audit-reader-fixture", frozenset({READ_SECURITY_AUDIT}))
        assert await grants.grant(
            RoleGrant(admin, role.name, AccessScope(ScopeKind.PLATFORM)),
            actor=admin,
            correlation_id=uuid4(),
        )
        review = SecurityAuditReview(
            AuthorizationService((role,), grants), reader, writer
        )
        now = datetime.now(UTC)
        target = uuid4()
        request = uuid4()
        affected = uuid4()
        first = SecurityAuditEvent(
            UUID(int=10),
            now,
            SecurityAction.ROTATE_CREDENTIAL,
            AuditOutcome.APPROVED,
            target,
            admin,
            affected,
            credential_version=3,
            previous_credential_version=1,
        )
        second = replace(first, id=UUID(int=30), actor=None)
        unrelated = replace(first, id=UUID(int=20), correlation_id=uuid4())
        for event in (second, unrelated, first):
            await writer.append(event)

        with pytest.raises(AuthorizationDenied):
            await review.list_by_correlation(
                denied, target, request_correlation_id=request, limit=1
            )
        page = await review.list_by_correlation(
            admin, target, request_correlation_id=request, limit=1
        )
        assert page.events == (first,) and page.next_cursor is not None
        last = await review.list_by_correlation(
            admin,
            target,
            request_correlation_id=request,
            limit=1,
            after=page.next_cursor,
        )
        assert last.events == (second,) and last.next_cursor is None
        with patch("extractflowia.application.audit.uuid4", return_value=first.id):
            with pytest.raises(PersistenceUnavailable):
                await review.list_by_correlation(
                    admin, target, request_correlation_id=request, limit=1
                )

        review_events = await reader.list_by_correlation(request, limit=10)
        assert len(review_events.events) == 3
        assert {event.resource_id for event in review_events.events} == {target}
        assert {event.action for event in review_events.events} == {
            SecurityAction.READ_SECURITY_AUDIT
        }
        assert [event.outcome for event in review_events.events].count(
            AuditOutcome.DENIED
        ) == 1

    _run_live_case(scenario)


def test_live_postgresql_artifact_registration(tmp_path: Path) -> None:
    _run_live_case(partial(_artifact_roundtrip, directory=tmp_path))


async def _artifact_roundtrip(connection: AsyncConnection, *, directory: Path) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    first = Project(ProjectId(uuid4()), "Artifact project", now, now)
    second = Project(ProjectId(uuid4()), "Other artifact project", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(first)
        await work.projects.add(second)

    catalog = PostgreSQLArtifactCatalog(connection)
    root = directory / "artifact-store"
    root.mkdir(mode=0o700)
    store = LocalArtifactStore(root, max_bytes=32)
    registration = ArtifactRegistration(
        catalog, store, "fixture-store", max_concurrent_writes=1
    )
    actor = Principal(uuid4(), PrincipalKind.USER)
    bootstrap = Principal(uuid4(), PrincipalKind.USER)
    roles = PostgreSQLRoleGrantStore(connection)
    role = Role(
        "fixture-artifact-writer",
        frozenset({REGISTER_ARTIFACT, INSPECT_ARTIFACT, READ_ARTIFACT}),
    )
    assert await roles.grant(
        RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, first.id)),
        actor=bootstrap,
        correlation_id=uuid4(),
    )
    operations = ArtifactOperations(
        AuthorizationService((role,), roles),
        registration,
        PostgreSQLSecurityStore(connection),
    )
    payload = b"source artifact fixture"
    correlation = uuid4()
    with pytest.raises(AuthorizationDenied):
        await operations.register(
            actor,
            second.id,
            ArtifactKind.SOURCE_DOCUMENT,
            "text/plain",
            BytesIO(payload),
            correlation_id=correlation,
        )
    assert list(root.iterdir()) == []
    ready = await operations.register(
        actor,
        first.id,
        ArtifactKind.SOURCE_DOCUMENT,
        "text/plain",
        BytesIO(payload),
        correlation_id=correlation,
    )
    assert (
        await operations.inspect(actor, first.id, ready.id, correlation_id=correlation)
        == ready
    )
    output = BytesIO()
    assert (
        await operations.read(
            actor, first.id, ready.id, output, correlation_id=correlation
        )
        == ready.reference
    )
    assert output.getvalue() == payload
    audit = await connection.execute(
        select(
            security_audit_events.c.action,
            security_audit_events.c.outcome,
            security_audit_events.c.resource_id,
        ).where(security_audit_events.c.correlation_id == correlation)
    )
    assert {tuple(row) for row in audit} == {
        ("register_artifact", "denied", second.id),
        ("register_artifact", "approved", first.id),
        ("inspect_artifact", "approved", ready.id),
        ("read_artifact", "approved", ready.id),
    }
    assert ready.reference is not None
    assert ready.reference.sha256 == sha256(payload).hexdigest()
    assert await catalog.find(first.id, ready.id) == ready
    assert await catalog.find(second.id, ready.id) is None
    with store.open_verified(ready.reference) as stream:
        assert stream.read() == payload
    assert not await catalog.confirm(
        first.id, replace(ready.reference, sha256="0" * 64)
    )

    pending = ArtifactRecord(
        ArtifactId(uuid4()),
        first.id,
        ArtifactKind.PROMPT,
        "text/plain",
        "fixture-store",
        now,
    )
    await catalog.stage(pending)
    candidate = ArtifactReference(pending.id, 0, sha256(b"").hexdigest())
    assert not await catalog.confirm(second.id, candidate)
    assert await catalog.find(first.id, pending.id) == pending
    blocked_output = BytesIO()
    with pytest.raises(ArtifactUnavailable):
        await operations.read(
            actor, first.id, pending.id, blocked_output, correlation_id=uuid4()
        )
    assert blocked_output.getvalue() == b""

    with pytest.raises(ArtifactLimitExceeded):
        await registration.register(
            first.id, ArtifactKind.PROVIDER_RESPONSE, "text/plain", BytesIO(b"x" * 33)
        )
    failed = await connection.scalar(
        select(artifact_records.c.id).where(
            artifact_records.c.kind == ArtifactKind.PROVIDER_RESPONSE.value,
            artifact_records.c.sha256.is_(None),
        )
    )
    assert failed is not None
    assert [path.name for path in root.iterdir()] == [ready.id.hex]


def test_live_postgresql_reconciles_interrupted_artifact(tmp_path: Path) -> None:
    _run_live_case(partial(_artifact_reconciliation, directory=tmp_path))


async def _artifact_reconciliation(
    connection: AsyncConnection, *, directory: Path
) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Recovery project", now, now)
    another = Project(ProjectId(uuid4()), "Other recovery project", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(project)
        await work.projects.add(another)

    root = directory / "recovery-store"
    root.mkdir(mode=0o700)
    store = LocalArtifactStore(root, max_bytes=32)
    catalog = PostgreSQLArtifactCatalog(connection)
    recoverer = ArtifactRegistration(
        catalog, store, "fixture-store", max_concurrent_writes=1
    )
    older = ArtifactRecord(
        ArtifactId(uuid4()),
        project.id,
        ArtifactKind.EVIDENCE,
        "text/plain",
        "fixture-store",
        now,
    )
    interrupted = replace(
        older, id=ArtifactId(uuid4()), created_at=now + timedelta(seconds=1)
    )
    wrong_store = replace(older, id=ArtifactId(uuid4()), store_name="other-store")
    wrong_project = replace(older, id=ArtifactId(uuid4()), project_id=another.id)
    for record in (interrupted, older, wrong_store, wrong_project):
        await catalog.stage(record)

    cutoff = now + timedelta(seconds=2)
    assert await catalog.list_pending(
        project.id, "fixture-store", before=cutoff, limit=1
    ) == (older,)
    assert (
        await catalog.list_pending(project.id, "fixture-store", before=now, limit=10)
        == ()
    )
    assert await catalog.list_pending(
        project.id, "fixture-store", before=cutoff, limit=10
    ) == (older, interrupted)

    payload = b"verified recovery fixture"
    expected = ArtifactReference(
        interrupted.id, len(payload), sha256(payload).hexdigest()
    )
    with pytest.raises(ArtifactIntegrityError):
        await recoverer.reconcile(project.id, expected)
    assert await catalog.find(project.id, expected.id) == interrupted

    store.store(BytesIO(payload), artifact_id=interrupted.id)
    with pytest.raises(ArtifactUnavailable):
        await recoverer.reconcile(another.id, expected)
    with pytest.raises(ArtifactIntegrityError):
        await recoverer.reconcile(project.id, replace(expected, sha256="0" * 64))
    assert await catalog.find(project.id, expected.id) == interrupted

    available = await recoverer.reconcile(project.id, expected)
    assert available.reference == expected
    assert await recoverer.reconcile(project.id, expected) == available
    assert await catalog.list_pending(
        project.id, "fixture-store", before=cutoff, limit=10
    ) == (older,)
    with pytest.raises(ArtifactIntegrityError):
        await recoverer.reconcile(project.id, replace(expected, sha256="0" * 64))


def test_live_postgresql_protects_retained_artifacts(tmp_path: Path) -> None:
    _run_live_case(partial(_retirement_roundtrip, directory=tmp_path))


async def _retirement_roundtrip(
    connection: AsyncConnection, *, directory: Path
) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Retirement fixture", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(project)

    root = directory / "retirement-store"
    root.mkdir(mode=0o700)
    catalog = PostgreSQLArtifactCatalog(connection)
    store = LocalArtifactStore(root, max_bytes=64)
    registration = ArtifactRegistration(
        catalog, store, "fixture-store", max_concurrent_writes=1
    )
    payload = b"retained historical fixture"
    record = await registration.register(
        project.id, ArtifactKind.EVIDENCE, "text/plain", BytesIO(payload)
    )
    retention = PostgreSQLArtifactRetention(connection)
    audit = PostgreSQLSecurityStore(connection)
    grants = PostgreSQLRoleGrantStore(connection)
    actor = Principal(uuid4(), PrincipalKind.USER)
    stranger = Principal(uuid4(), PrincipalKind.USER)
    role = Role("fixture-retirer", frozenset({RETIRE_ARTIFACT}))
    correlation = uuid4()
    assert await grants.grant(
        RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)),
        actor=actor,
        correlation_id=uuid4(),
    )
    service = ArtifactRetirement(
        AuthorizationService((role,), grants), retention, audit
    )
    with pytest.raises(AuthorizationDenied):
        await service.retire(
            stranger, project.id, record.id, correlation_id=correlation
        )
    execution, recovery = uuid4(), uuid4()
    assert await retention.hold(
        project.id, record.id, execution, ArtifactHoldKind.EXECUTION
    )
    assert not await retention.hold(
        project.id, record.id, execution, ArtifactHoldKind.EXECUTION
    )
    assert await retention.hold(
        project.id, record.id, recovery, ArtifactHoldKind.RECOVERY
    )
    with pytest.raises(ArtifactRetained):
        await service.retire(actor, project.id, record.id, correlation_id=correlation)
    assert await retention.release(
        project.id, record.id, execution, ArtifactHoldKind.EXECUTION
    )
    assert not await retention.release(
        project.id, record.id, uuid4(), ArtifactHoldKind.RECOVERY
    )
    with pytest.raises(ArtifactRetained):
        await service.retire(actor, project.id, record.id, correlation_id=correlation)
    assert await retention.release(
        project.id, record.id, recovery, ArtifactHoldKind.RECOVERY
    )

    existing = SecurityAuditEvent(
        uuid4(),
        datetime.now(UTC),
        SecurityAction.AUTHENTICATE,
        AuditOutcome.APPROVED,
        uuid4(),
        actor,
    )
    await audit.append(existing)
    with patch(
        "extractflowia.adapters.postgresql.artifact_retention.uuid4",
        return_value=existing.id,
    ):
        with pytest.raises(PersistenceUnavailable):
            await service.retire(
                actor, project.id, record.id, correlation_id=correlation
            )
    assert await catalog.find(project.id, record.id) == record
    assert await service.retire(
        actor, project.id, record.id, correlation_id=correlation
    )
    assert not await service.retire(
        actor, project.id, record.id, correlation_id=correlation
    )
    assert not await retention.hold(
        project.id, record.id, execution, ArtifactHoldKind.EXECUTION
    )
    retired = await catalog.find(project.id, record.id)
    assert retired is not None and retired.retired_at is not None
    assert retired.reference == record.reference
    assert (root / record.id.hex).read_bytes() == payload
    output = BytesIO()
    with pytest.raises(ArtifactUnavailable):
        await registration.read(project.id, record.id, output)
    assert output.getvalue() == b""
    events = await connection.execute(
        select(security_audit_events.c.outcome).where(
            security_audit_events.c.correlation_id == correlation,
            security_audit_events.c.resource_id == record.id,
        )
    )
    assert sorted(events.scalars()) == ["approved", "denied", "denied", "denied"]


def test_live_postgresql_resumes_authorized_artifact_purge(tmp_path: Path) -> None:
    _run_live_case(partial(_purge_roundtrip, directory=tmp_path))


async def _purge_roundtrip(connection: AsyncConnection, *, directory: Path) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Purge fixture", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(project)
    root = directory / "purge-store"
    root.mkdir(mode=0o700)
    store = LocalArtifactStore(root, max_bytes=64)
    catalog = PostgreSQLArtifactCatalog(connection)
    registration = ArtifactRegistration(
        catalog, store, "fixture-store", max_concurrent_writes=1
    )
    payload = b"disposable fixture content"
    record = await registration.register(
        project.id, ArtifactKind.EVIDENCE, "text/plain", BytesIO(payload)
    )
    file = root / record.id.hex
    assert record.reference is not None

    actor = Principal(uuid4(), PrincipalKind.USER)
    stranger = Principal(uuid4(), PrincipalKind.USER)
    audit = PostgreSQLSecurityStore(connection)
    schema = await connection.scalar(text("SELECT current_schema()"))
    assert isinstance(schema, str)
    head = _migration_head()
    with pytest.raises(PostgreSQLNotReady) as failure:
        async with connection.begin_nested():
            await connection.execute(
                text(
                    "ALTER TABLE security_audit_events RENAME TO fixture_unavailable_audit"
                )
            )
            await PostgreSQLArtifactRetention.open(
                connection, schema=schema, revision=head
            )
    assert failure.value.issue is ReadinessIssue.TABLE_UNAVAILABLE
    retention = await PostgreSQLArtifactRetention.open(
        connection, schema=schema, revision=head
    )
    grants = PostgreSQLRoleGrantStore(connection)
    role = Role("fixture-purge-role", frozenset({PURGE_ARTIFACT, RETIRE_ARTIFACT}))
    assert await grants.grant(
        RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)),
        actor=actor,
        correlation_id=uuid4(),
    )
    authorization = AuthorizationService((role,), grants)
    retire = ArtifactRetirement(authorization, retention, audit)
    purge = ArtifactPurge(authorization, retention, store, "fixture-store", audit)
    correlation = uuid4()

    with pytest.raises(AuthorizationDenied):
        await purge.purge(stranger, project.id, record.id, correlation_id=correlation)
    assert not await purge.purge(
        actor, project.id, record.id, correlation_id=correlation
    )
    assert file.read_bytes() == payload
    assert await retire.retire(actor, project.id, record.id, correlation_id=correlation)
    inventory = await catalog.inventory(project.id, "fixture-store", limit=5)
    assert [item.state for item in inventory.items] == [ArtifactInventoryState.RETIRED]

    existing = SecurityAuditEvent(
        uuid4(),
        datetime.now(UTC),
        SecurityAction.AUTHENTICATE,
        AuditOutcome.APPROVED,
        uuid4(),
        actor,
    )
    await audit.append(existing)
    with patch(
        "extractflowia.adapters.postgresql.artifact_retention.uuid4",
        return_value=existing.id,
    ):
        with pytest.raises(PersistenceUnavailable):
            await purge.purge(actor, project.id, record.id, correlation_id=correlation)
    assert file.read_bytes() == payload

    file.write_bytes(b"x" * len(payload))
    with pytest.raises(ArtifactIntegrityError):
        await purge.purge(actor, project.id, record.id, correlation_id=correlation)
    assert file.read_bytes() == b"x" * len(payload)
    file.write_bytes(payload)

    # Simulate interruption after physical removal and before database completion.
    request = await retention.begin_purge(
        project.id, record.id, "fixture-store", actor=actor, correlation_id=correlation
    )
    assert request == record.reference
    inventory = await catalog.inventory(project.id, "fixture-store", limit=5)
    assert [item.state for item in inventory.items] == [
        ArtifactInventoryState.PURGE_PENDING
    ]

    assert store.remove_verified(request)
    assert await purge.purge(actor, project.id, record.id, correlation_id=correlation)
    assert not await purge.purge(
        actor, project.id, record.id, correlation_id=correlation
    )
    assert not file.exists()
    inventory = await catalog.inventory(project.id, "fixture-store", limit=5)
    assert [item.state for item in inventory.items] == [ArtifactInventoryState.PURGED]

    saved = await catalog.find(project.id, record.id)
    assert (
        saved is not None
        and saved.retired_at is not None
        and saved.reference == record.reference
    )

    events = await connection.execute(
        select(security_audit_events.c.action, security_audit_events.c.outcome).where(
            security_audit_events.c.correlation_id == correlation
        )
    )
    assert sorted(tuple(row) for row in events) == [
        ("complete_artifact_purge", "approved"),
        ("request_artifact_purge", "approved"),
        ("request_artifact_purge", "denied"),
        ("retire_artifact", "approved"),
    ]
    assert (
        await connection.scalar(
            select(artifact_purges.c.completed_at).where(
                artifact_purges.c.artifact_id == record.id
            )
        )
        is not None
    )


def test_live_postgresql_artifact_inventory_is_scoped_and_paged(tmp_path: Path) -> None:
    _run_live_case(partial(_artifact_inventory, directory=tmp_path))


async def _artifact_inventory(connection: AsyncConnection, *, directory: Path) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    project = Project(ProjectId(uuid4()), "Inventory fixture", now, now)
    other = Project(ProjectId(uuid4()), "Other inventory fixture", now, now)
    async with PostgreSQLProjectPersistence(connection).transaction() as work:
        await work.projects.add(project)
        await work.projects.add(other)

    root = directory / "inventory-store"
    root.mkdir(mode=0o700)
    storage = LocalArtifactStore(root, max_bytes=64)
    schema = await connection.scalar(text("SELECT current_schema()"))
    assert isinstance(schema, str)
    head = _migration_head()
    with pytest.raises(PostgreSQLNotReady) as failure:
        async with connection.begin_nested():
            await connection.execute(
                text("ALTER TABLE artifact_purges RENAME TO fixture_unavailable_purges")
            )
            await PostgreSQLArtifactCatalog.open(
                connection, schema=schema, revision=head
            )
    assert failure.value.issue is ReadinessIssue.TABLE_UNAVAILABLE
    catalog = await PostgreSQLArtifactCatalog.open(
        connection, schema=schema, revision=head
    )
    first = ArtifactRecord(
        ArtifactId(UUID(int=1)),
        project.id,
        ArtifactKind.REPORT,
        "text/plain",
        "fixture-store",
        now,
    )
    second = replace(first, id=ArtifactId(UUID(int=2)))
    third = replace(
        first, id=ArtifactId(UUID(int=3)), created_at=now + timedelta(seconds=1)
    )
    other_store = replace(first, id=ArtifactId(UUID(int=4)), store_name="other")
    other_project = replace(first, id=ArtifactId(UUID(int=5)), project_id=other.id)
    for record in (third, second, first, other_store, other_project):
        await catalog.stage(record)
    verified = storage.store(BytesIO(b"verified fixture"), artifact_id=second.id)
    assert await catalog.confirm(project.id, verified)

    actor = Principal(uuid4(), PrincipalKind.USER)
    grants = PostgreSQLRoleGrantStore(connection)
    role = Role("fixture-inventory-role", frozenset({LIST_ARTIFACT_INVENTORY}))
    assert await grants.grant(
        RoleGrant(actor, role.name, AccessScope(ScopeKind.PROJECT, project.id)),
        actor=actor,
        correlation_id=uuid4(),
    )
    registration = ArtifactRegistration(
        catalog, storage, "fixture-store", max_concurrent_writes=1
    )
    operations = ArtifactOperations(
        AuthorizationService((role,), grants),
        registration,
        PostgreSQLSecurityStore(connection),
    )
    correlation = uuid4()
    with pytest.raises(AuthorizationDenied):
        await operations.inventory(actor, other.id, limit=2, correlation_id=correlation)

    page = await operations.inventory(
        actor, project.id, limit=1, correlation_id=correlation
    )
    assert [(item.record.id, item.state) for item in page.items] == [
        (first.id, ArtifactInventoryState.PENDING)
    ]
    assert page.next_cursor is not None and page.next_cursor.created_at == now
    next_page = await operations.inventory(
        actor, project.id, limit=2, correlation_id=correlation, after=page.next_cursor
    )
    assert [(item.record.id, item.state) for item in next_page.items] == [
        (second.id, ArtifactInventoryState.AVAILABLE),
        (third.id, ArtifactInventoryState.PENDING),
    ]
    assert next_page.next_cursor is None


def test_live_postgresql_profile_resolves_the_credential_and_checks_health() -> None:
    raw = getenv(_TEST_URL)
    if not raw:
        pytest.skip(f"Set {_TEST_URL} to a dedicated local PostgreSQL test database")
    url = _local_test_url(raw)
    password = url.password or getenv("PGPASSWORD")
    if password is None:
        pytest.skip("The profile test requires a password for the local fixture")
    assert (
        url.host is not None and url.database is not None and url.username is not None
    )

    profile_id = uuid4()
    reference = CredentialReference(CredentialId(uuid4()), 1)
    profile = read_postgresql_profile(
        BytesIO(
            json.dumps(
                {
                    "version": 1,
                    "id": str(profile_id),
                    "name": "Fixture",
                    "host": url.host,
                    "port": url.port or 5432,
                    "database": url.database,
                    "username": url.username,
                    "credential": {
                        "id": str(reference.id),
                        "version": reference.version,
                    },
                    "transport": PostgreSQLTransport.LOCAL_LOOPBACK.value,
                    "connection_timeout_seconds": 2,
                    "max_connections": 1,
                }
            ).encode()
        ),
        input_format=ProfileInputFormat.JSON,
        allow_local_loopback=True,
    )
    locator = SecretLocator(ENVIRONMENT_PROVIDER, "database-fixture")
    metadata = CredentialMetadata(
        reference, CredentialCategory.DATABASE, str(profile_id), locator
    )
    access = SecretAccess(
        "fixture-service", "connect", CredentialCategory.DATABASE, str(profile_id)
    )
    reads: list[str] = []
    current = metadata
    replacement = replace(metadata, reference=replace(reference, version=2))

    class Reader:
        async def get(self, key: CredentialReference) -> CredentialMetadata | None:
            return metadata if key == reference else None

        async def get_active(
            self, credential_id: CredentialId
        ) -> CredentialMetadata | None:
            return current if credential_id == reference.id else None

    class Policy:
        async def allows(
            self, request: SecretAccess, candidate: CredentialMetadata
        ) -> bool:
            return request == access and candidate in (metadata, replacement)

    def read_secret(name: str) -> str | None:
        reads.append(name)
        return password

    provider = EnvironmentSecretProvider(
        {
            ("database-fixture", 1): "FIXTURE_DB",
            ("database-fixture", 2): "FIXTURE_DB_REPLACEMENT",
        },
        read_secret,
    )
    reader = Reader()
    secrets = SecretManager(
        reader, Policy(), {ENVIRONMENT_PROVIDER: provider}, active_credentials=reader
    )

    async def scenario() -> None:
        nonlocal current
        engine = create_postgresql_engine(profile, secrets, access)
        try:
            assert engine.url.password is None
            assert reads == []
            health = await check_postgresql_health(engine)
            assert health.server_version_num > 0
            assert not health.read_only and not health.tls_active
            assert health.schema == profile.schema
            assert await check_postgresql_health(engine) == health
            assert reads == ["FIXTURE_DB"]
            with pytest.raises(PostgreSQLNotReady) as failure:
                await PostgreSQLProjectPersistence.open(
                    engine, schema=profile.schema, revision=_migration_head()
                )
            assert failure.value.issue is ReadinessIssue.TABLE_UNAVAILABLE
            assert await check_postgresql_health(engine) == health
            async with engine.connect() as held:
                backend = await held.scalar(text("SELECT pg_catalog.pg_backend_pid()"))
                with pytest.raises(PoolTimeout):
                    async with asyncio.timeout(5), engine.connect():
                        pytest.fail("The pool exceeded the configured connection limit")
                assert (
                    await held.scalar(text("SELECT pg_catalog.pg_backend_pid()"))
                    == backend
                )
                async with asyncio.timeout(5):
                    diagnostic = await diagnose_postgresql_storage(
                        engine,
                        PostgreSQLReadinessRequirement(
                            profile.schema, _migration_head(), ()
                        ),
                    )
                assert diagnostic.status is StorageHealthStatus.UNAVAILABLE
                assert diagnostic.issue is ReadinessIssue.POOL_TIMEOUT
                assert diagnostic.attempts == 1
                assert diagnostic.checked_out_connections == 1
                assert reads == ["FIXTURE_DB"]
            async with engine.connect() as held:
                released = asyncio.Event()

                async def release_after_first_timeout() -> None:
                    await released.wait()
                    await held.close()

                async def observed_check(
                    bind: AsyncEngine | AsyncConnection,
                    requirement: PostgreSQLReadinessRequirement,
                ) -> None:
                    try:
                        await check_postgresql_bind_readiness(bind, requirement)
                    except PostgreSQLNotReady as error:
                        if error.issue is ReadinessIssue.POOL_TIMEOUT:
                            released.set()
                        raise

                with patch(
                    "extractflowia.adapters.postgresql.readiness.check_postgresql_bind_readiness",
                    observed_check,
                ):
                    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
                        tasks.create_task(release_after_first_timeout())
                        diagnostic = await diagnose_postgresql_storage(
                            engine,
                            PostgreSQLReadinessRequirement(
                                profile.schema, _migration_head(), ()
                            ),
                            retry_pool_timeout=True,
                        )
                assert diagnostic.status is StorageHealthStatus.DEGRADED
                assert diagnostic.issue is ReadinessIssue.TABLE_UNAVAILABLE
                assert diagnostic.attempts == 2
            async with engine.connect() as recovered:
                assert (
                    await recovered.scalar(text("SELECT pg_catalog.pg_backend_pid()"))
                    == backend
                )
            assert reads == ["FIXTURE_DB"]
            await engine.dispose()
            assert await check_postgresql_health(engine) == health
            assert reads == ["FIXTURE_DB", "FIXTURE_DB"]
        finally:
            await engine.dispose()

        rotating = create_postgresql_engine(
            replace(profile, credential=ActiveCredentialReference(reference.id)),
            secrets,
            access,
        )
        try:
            async with rotating.connect() as held:
                assert reads[-1] == "FIXTURE_DB"
                current = replacement
                assert await held.scalar(text("SELECT 1")) == 1
                assert reads[-1] == "FIXTURE_DB"
            await rotating.dispose()
            assert await check_postgresql_health(rotating) == health
            assert reads[-2:] == ["FIXTURE_DB", "FIXTURE_DB_REPLACEMENT"]
        finally:
            await rotating.dispose()

        buffer = TelemetryBuffer(4)
        context = OperationContext(uuid4())
        telemetry = OperationTelemetry(context, buffer)
        with pytest.raises(PostgreSQLNotReady) as failure:
            async with open_postgresql_research_storage(
                profile,
                secrets,
                access,
                revision=_migration_head(),
                telemetry=telemetry,
            ):
                pytest.fail("An unmigrated database must not expose repositories")
        assert failure.value.issue is ReadinessIssue.TABLE_UNAVAILABLE

        unavailable_secrets = SecretManager(reader, Policy(), {})
        with pytest.raises(PersistenceUnavailable):
            async with open_postgresql_research_storage(
                profile,
                unavailable_secrets,
                access,
                revision=_migration_head(),
                telemetry=telemetry,
            ):
                pytest.fail("Unavailable credentials must not expose repositories")

        fixture_engine = create_postgresql_engine(profile, secrets, access)
        try:
            async with _committed_test_schema(fixture_engine) as schema:
                ready_profile = replace(profile, schema=schema)
                version = health.server_version_num
                rejected_version = PostgreSQLVersionRange(version - 1, version)
                with pytest.raises(PostgreSQLNotReady) as rejected:
                    async with open_postgresql_research_storage(
                        ready_profile,
                        secrets,
                        access,
                        revision=_migration_head(),
                        versions=rejected_version,
                    ):
                        pytest.fail(
                            "An incompatible PostgreSQL server must not expose repositories"
                        )
                assert rejected.value.issue is ReadinessIssue.SERVER_VERSION_MISMATCH

                async with open_postgresql_research_storage(
                    ready_profile,
                    secrets,
                    access,
                    revision=_migration_head(),
                    versions=PostgreSQLVersionRange(version, version + 1),
                    telemetry=telemetry,
                ) as storage:
                    now = datetime.now(UTC)
                    project = Project(ProjectId(uuid4()), "Bootstrap fixture", now, now)
                    async with storage.projects.transaction() as work:
                        await work.projects.add(project)
                    async with storage.projects.transaction() as work:
                        assert await work.projects.get(project.id) == project
                    page = await storage.artifacts.inventory(
                        project.id, "fixture", limit=1
                    )
                    assert page.items == ()
                    assert (
                        await storage.variable_results.get(
                            project.id, VariableResultId(uuid4())
                        )
                        is None
                    )
        finally:
            await fixture_engine.dispose()

        recorded: list[OperationalEvent] = []

        class Destination:
            async def write(self, event: OperationalEvent) -> None:
                recorded.append(event)

        assert await buffer.drain(Destination(), max_events=5) == 3
        assert [event.type for event in recorded] == [
            OperationalEventType.STORAGE_INCOMPATIBLE,
            OperationalEventType.STORAGE_UNAVAILABLE,
            OperationalEventType.STORAGE_READY,
        ]
        assert {event.context for event in recorded} == {context}
        assert all(event.duration_ms is not None for event in recorded)

    asyncio.run(scenario())


def test_live_postgresql_checks_schema_revision_and_workload_privileges() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        head = _migration_head()
        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        read_projects = RequiredTableAccess(
            "projects", frozenset({TablePrivilege.SELECT})
        )
        requirement = PostgreSQLReadinessRequirement(
            schema,
            head,
            (read_projects,),
            capabilities=frozenset({StorageCapability.TRANSACTIONS}),
        )
        metrics = OperationalMetrics()
        diagnostic = await diagnose_postgresql_storage(
            connection, requirement, observer=metrics
        )
        assert diagnostic.status is StorageHealthStatus.READY
        assert diagnostic.issue is None and diagnostic.probe_seconds >= 0
        degraded = await diagnose_postgresql_storage(
            connection, replace(requirement, revision="old"), observer=metrics
        )
        assert degraded.status is StorageHealthStatus.DEGRADED
        assert degraded.issue is ReadinessIssue.REVISION_MISMATCH
        observed = metrics.snapshot().storage
        assert observed.ready_probes_total == observed.degraded_probes_total == 1
        assert observed.unavailable_probes_total == 0
        assert sum(observed.probe_duration_bucket_counts) == 2
        assert (
            observed.probe_duration_sum_seconds
            == diagnostic.probe_seconds + degraded.probe_seconds
        )
        execution_capabilities = frozenset(
            {StorageCapability.TASK_OWNERSHIP, StorageCapability.BUDGET_RESERVATIONS}
        )
        with pytest.raises(UnsupportedStorageCapabilities) as unsupported:
            await require_postgresql_readiness(
                connection,
                replace(
                    requirement,
                    capabilities=requirement.capabilities | execution_capabilities,
                ),
            )
        assert unsupported.value.missing == execution_capabilities
        assert (
            await require_postgresql_readiness(connection, requirement)
        ).schema == schema

        for invalid, issue in (
            (replace(requirement, schema="other"), ReadinessIssue.SCHEMA_MISMATCH),
            (replace(requirement, revision="old"), ReadinessIssue.REVISION_MISMATCH),
            (
                replace(requirement, tables=(replace(read_projects, table="absent"),)),
                ReadinessIssue.TABLE_UNAVAILABLE,
            ),
        ):
            with pytest.raises(PostgreSQLNotReady) as failure:
                await require_postgresql_readiness(connection, invalid)
            assert failure.value.issue is issue

        await connection.execute(text("SET LOCAL ROLE pg_read_all_data"))
        await require_postgresql_readiness(connection, requirement)
        write_projects = replace(
            read_projects, privileges=frozenset({TablePrivilege.INSERT})
        )
        with pytest.raises(PostgreSQLNotReady) as failure:
            await require_postgresql_readiness(
                connection, replace(requirement, tables=(write_projects,))
            )
        assert failure.value.issue is ReadinessIssue.PRIVILEGE_MISSING

        with pytest.raises(PostgreSQLNotReady) as failure:
            await PostgreSQLProjectPersistence.open(
                connection, schema=schema, revision=head
            )
        assert failure.value.issue is ReadinessIssue.PRIVILEGE_MISSING

        for open_store in (
            PostgreSQLSecurityStore.open,
            PostgreSQLRoleGrantStore.open,
            partial(
                PostgreSQLLoginStore.open,
                limits=LoginAttemptLimits(2, 2, timedelta(minutes=5)),
                counter_key=SecretValue(bytes(range(32))),
            ),
        ):
            with pytest.raises(PostgreSQLNotReady) as failure:
                await open_store(connection, schema=schema, revision=head)
            assert failure.value.issue is ReadinessIssue.PRIVILEGE_MISSING

    _run_live_case(scenario)


def test_live_postgresql_preserves_versioned_variable_results() -> None:
    async def scenario(connection: AsyncConnection) -> None:
        now = datetime(2026, 1, 1, tzinfo=UTC)
        project = Project(ProjectId(uuid4()), "Variable result fixture", now, now)
        other = Project(ProjectId(uuid4()), "Other result fixture", now, now)
        entity = Entity(EntityId(uuid4()), project.id, "Fixture", "region", now, now)
        sibling = replace(entity, id=EntityId(uuid4()), name="Other entity")
        async with PostgreSQLProjectPersistence(connection).transaction() as work:
            await work.projects.add(project)
            await work.projects.add(other)
            await work.entities.add(entity)
            await work.entities.add(sibling)

        schema = await connection.scalar(text("SELECT current_schema()"))
        assert isinstance(schema, str)
        store = await PostgreSQLVariableResultRepository.open(
            connection, schema=schema, revision="0011"
        )
        result = VariableResult(
            id=VariableResultId(UUID(int=10)),
            entity_id=entity.id,
            definition=VariableDefinitionRef(VariableId(uuid4()), "v1"),
            execution_id=ExecutionId(uuid4()),
            observation=ObservationContext(
                ReferencePeriod(date(2025, 1, 1), date(2025, 12, 31)), "annual", now
            ),
            kind=ValueKind.DECIMAL,
            status=ResultStatus(
                Availability.AVAILABLE,
                ProcessingStatus.COMPLETED,
                acceptance=AcceptanceStatus.ACCEPTED,
            ),
            value=CanonicalValue(ValueKind.DECIMAL, Decimal("1234567890.012345678900")),
            evidence_ids=(EvidenceId(uuid4()),),
            metadata=ValueMetadata("unit", "USD", 12),
            temporal=TemporalMetadata(
                publication_date=date(2026, 1, 1), extracted_at=now
            ),
        )
        revised_definition = replace(
            result,
            id=VariableResultId(uuid4()),
            definition=replace(result.definition, version="v2"),
            status=ResultStatus(Availability.NOT_AVAILABLE, ProcessingStatus.COMPLETED),
            value=None,
        )
        structured = replace(
            result,
            id=VariableResultId(uuid4()),
            definition=VariableDefinitionRef(VariableId(uuid4()), "v1"),
            kind=ValueKind.OBJECT,
            value=CanonicalValue(
                ValueKind.OBJECT,
                (
                    ("z_first", CanonicalValue(ValueKind.BOOLEAN, False)),
                    ("a_second", CanonicalValue(ValueKind.INTEGER, 0)),
                ),
            ),
        )
        await store.add(project.id, structured)
        assert await store.get(project.id, structured.id) == structured
        await store.add(project.id, result)
        await store.add(project.id, revised_definition)
        with pytest.raises(PersistenceConstraintViolation):
            await store.add(other.id, replace(result, id=VariableResultId(uuid4())))
        assert await store.get(other.id, result.id) is None
        stored = await store.get(project.id, result.id)
        assert stored == result
        assert stored.value is not None
        assert str(stored.value.payload) == "1234567890.012345678900"
        assert await store.get(project.id, revised_definition.id) == revised_definition

        subsequent = replace(result, id=VariableResultId(UUID(int=30)))
        sibling_result = replace(
            result, id=VariableResultId(UUID(int=20)), entity_id=sibling.id
        )
        await store.add(project.id, subsequent)
        await store.add(project.id, sibling_result)
        first = await store.list_for_definition(
            project.id, entity.id, result.definition, limit=1
        )
        assert first.items == (result,)
        assert first.next_cursor == result.id
        last = await store.list_for_definition(
            project.id, entity.id, result.definition, limit=1, after=first.next_cursor
        )
        assert last.items == (subsequent,)
        assert last.next_cursor is None
        isolated = await store.list_for_definition(
            other.id, entity.id, result.definition, limit=1
        )
        assert isolated.items == () and isolated.next_cursor is None
        version_page = await store.list_for_definition(
            project.id, entity.id, revised_definition.definition, limit=1
        )
        assert version_page.items == (revised_definition,)
        assert version_page.next_cursor is None
        with pytest.raises(ValueError, match="page limit"):
            await store.list_for_definition(
                project.id, entity.id, result.definition, limit=0
            )

        await _verify_variable_result_index_roundtrip(
            connection, store, project.id, result, subsequent
        )

    _run_live_case(scenario, revision="0011")


async def _verify_variable_result_index_roundtrip(
    connection: AsyncConnection,
    store: PostgreSQLVariableResultRepository,
    project_id: ProjectId,
    first: VariableResult,
    second: VariableResult,
) -> None:
    def index_columns(sync_connection: Connection) -> tuple[str | None, ...]:
        indexes = inspect(sync_connection).get_indexes("variable_results")
        return next(
            tuple(index["column_names"])
            for index in indexes
            if index["name"] == "ix_variable_results_project_entity_definition"
        )

    def downgrade(sync_connection: Connection) -> None:
        command.downgrade(_migration_config(sync_connection), "0010")

    scope = ("project_id", "entity_id", "variable_id", "variable_version")
    await connection.run_sync(downgrade)
    assert await connection.run_sync(index_columns) == scope
    assert (
        await connection.scalar(text("SELECT version_num FROM alembic_version"))
        == "0010"
    )
    assert await store.get(project_id, first.id) == first
    assert await store.get(project_id, second.id) == second

    await connection.run_sync(_upgrade, "0011")
    assert await connection.run_sync(index_columns) == (*scope, "id")
    assert (
        await connection.scalar(text("SELECT version_num FROM alembic_version"))
        == "0011"
    )
    page = await store.list_for_definition(
        project_id, first.entity_id, first.definition, limit=2
    )
    assert page.items == (first, second)
    assert page.next_cursor is None


def _migration_head() -> str:
    head = ScriptDirectory.from_config(
        Config(str(_ROOT / "alembic.ini"))
    ).get_current_head()
    assert head is not None
    return head


def _run_live_case(
    case: Callable[[AsyncConnection], Awaitable[None]], *, revision: str = "head"
) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        async with engine.connect() as connection, connection.begin() as isolation:
            namespace = "extractflowia_case_" + uuid4().hex
            await connection.execute(text(f'CREATE SCHEMA "{namespace}"'))
            await connection.execute(text(f'SET LOCAL search_path TO "{namespace}"'))
            assert await connection.scalar(text("SELECT current_schema()")) == namespace
            await connection.run_sync(_upgrade, revision)
            await case(connection)
            await isolation.rollback()

    _run_live_engine(scenario)


@asynccontextmanager
async def _committed_test_schema(engine: AsyncEngine) -> AsyncIterator[str]:
    schema = "extractflowia_case_" + uuid4().hex
    async with engine.begin() as setup:
        await setup.execute(text(f'CREATE SCHEMA "{schema}"'))
        await setup.execute(text(f'SET LOCAL search_path TO "{schema}"'))
        await setup.run_sync(_upgrade)

    try:
        yield schema
    finally:
        async with engine.begin() as cleanup:
            await cleanup.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))


def _run_live_engine(case: Callable[[AsyncEngine], Awaitable[None]]) -> None:
    raw = getenv(_TEST_URL)
    if not raw:
        pytest.skip(f"Set {_TEST_URL} to a dedicated local PostgreSQL test database")
    try:
        url = _local_test_url(raw)
    except ValueError:
        url = None
    if url is None:
        pytest.fail(
            "Use a psycopg URL for the dedicated loopback database extractflowia_test"
        )

    async def scenario() -> None:
        engine = create_async_engine(
            url,
            hide_parameters=True,
            connect_args={"hostaddr": url.host, "connect_timeout": 5, "options": ""},
        )
        try:
            await case(engine)
        finally:
            await engine.dispose()

    try:
        asyncio.run(scenario())
    except SQLAlchemyError:
        pytest.fail(
            "Unable to validate the dedicated local PostgreSQL test database",
            pytrace=False,
        )
