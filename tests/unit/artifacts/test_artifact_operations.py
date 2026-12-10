import asyncio
from datetime import UTC, datetime
from io import BytesIO
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from extractflowia.application.artifacts import (
    INSPECT_ARTIFACT,
    LIST_PENDING_ARTIFACTS,
    RECONCILE_ARTIFACT,
    REGISTER_ARTIFACT,
    ArtifactOperations,
    ArtifactRegistration,
)
from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import (
    ArtifactId,
    ArtifactKind,
    ArtifactReference,
    ArtifactUnavailable,
)
from extractflowia.security.audit import (
    AuditOutcome,
    SecurityAction,
    SecurityAuditStore,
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

ACTOR = Principal(uuid4(), PrincipalKind.USER)
PROJECT = ProjectId(uuid4())
OTHER = ProjectId(uuid4())
ARTIFACT = ArtifactId(uuid4())
CORRELATION = uuid4()


class Grants:
    def __init__(self, permission: Permission) -> None:
        self.role = Role("fixture-artifact-role", frozenset({permission}))

    async def for_principal(self, principal: Principal) -> tuple[RoleGrant, ...]:
        return (
            RoleGrant(ACTOR, self.role.name, AccessScope(ScopeKind.PROJECT, PROJECT)),
        )


@pytest.mark.parametrize(
    ("permission", "requested_project"),
    [(REGISTER_ARTIFACT, OTHER), (INSPECT_ARTIFACT, PROJECT)],
)
def test_registration_rejects_wrong_project_or_permission_before_staging(
    permission: Permission,
    requested_project: ProjectId,
) -> None:
    grants = Grants(permission)
    registration = AsyncMock(spec=ArtifactRegistration)
    audit = AsyncMock(spec=SecurityAuditStore)
    operations = ArtifactOperations(
        AuthorizationService((grants.role,), grants), registration, audit
    )
    with pytest.raises(AuthorizationDenied):
        asyncio.run(
            operations.register(
                ACTOR,
                requested_project,
                ArtifactKind.EVIDENCE,
                "text/plain",
                BytesIO(b"fixture"),
                correlation_id=CORRELATION,
            )
        )
    registration.register.assert_not_awaited()
    audit.append.assert_awaited_once()
    event = audit.append.await_args.args[0]
    assert (event.outcome, event.action, event.resource_id) == (
        AuditOutcome.DENIED,
        SecurityAction.REGISTER_ARTIFACT,
        requested_project,
    )


def test_authorized_registration_does_not_stage_if_audit_store_is_unavailable() -> None:
    grants = Grants(REGISTER_ARTIFACT)
    registration = AsyncMock(spec=ArtifactRegistration)
    audit = AsyncMock(spec=SecurityAuditStore)
    audit.append.side_effect = RuntimeError("private fixture")
    operations = ArtifactOperations(
        AuthorizationService((grants.role,), grants), registration, audit
    )
    with pytest.raises(ArtifactUnavailable, match="could not be audited") as failure:
        asyncio.run(
            operations.register(
                ACTOR,
                PROJECT,
                ArtifactKind.EVIDENCE,
                "text/plain",
                BytesIO(b"fixture"),
                correlation_id=CORRELATION,
            )
        )
    assert failure.value.__context__ is None
    registration.register.assert_not_awaited()


def test_inspection_permission_does_not_allow_reconciliation_or_pending_enumeration() -> (
    None
):
    grants = Grants(INSPECT_ARTIFACT)
    registration = AsyncMock(spec=ArtifactRegistration)
    audit = AsyncMock(spec=SecurityAuditStore)
    operations = ArtifactOperations(
        AuthorizationService((grants.role,), grants), registration, audit
    )
    registration.find.return_value = None
    assert (
        asyncio.run(
            operations.inspect(ACTOR, PROJECT, ARTIFACT, correlation_id=CORRELATION)
        )
        is None
    )
    with pytest.raises(AuthorizationDenied):
        asyncio.run(
            operations.reconcile(
                ACTOR,
                PROJECT,
                ArtifactReference(ARTIFACT, 0, "0" * 64),
                correlation_id=CORRELATION,
            )
        )
    with pytest.raises(AuthorizationDenied):
        asyncio.run(
            operations.list_pending(
                ACTOR,
                PROJECT,
                before=datetime.now(UTC),
                limit=1,
                correlation_id=CORRELATION,
            )
        )
    registration.reconcile.assert_not_awaited()
    registration.list_pending.assert_not_awaited()


@pytest.mark.parametrize("permission", [RECONCILE_ARTIFACT, LIST_PENDING_ARTIFACTS])
def test_recovery_permissions_do_not_imply_metadata_inspection(
    permission: Permission,
) -> None:
    grants = Grants(permission)
    registration = AsyncMock(spec=ArtifactRegistration)
    audit = AsyncMock(spec=SecurityAuditStore)
    operations = ArtifactOperations(
        AuthorizationService((grants.role,), grants), registration, audit
    )
    with pytest.raises(AuthorizationDenied):
        asyncio.run(
            operations.inspect(ACTOR, PROJECT, ARTIFACT, correlation_id=CORRELATION)
        )
    registration.find.assert_not_awaited()


def test_inspection_does_not_permit_access_to_artifact_bytes() -> None:
    grants = Grants(INSPECT_ARTIFACT)
    registration = AsyncMock(spec=ArtifactRegistration)
    audit = AsyncMock(spec=SecurityAuditStore)
    operations = ArtifactOperations(
        AuthorizationService((grants.role,), grants), registration, audit
    )
    destination = BytesIO()
    with pytest.raises(AuthorizationDenied):
        asyncio.run(
            operations.read(
                ACTOR, PROJECT, ARTIFACT, destination, correlation_id=CORRELATION
            )
        )
    assert destination.getvalue() == b""
    registration.read.assert_not_awaited()
    assert audit.append.await_args.args[0].action is SecurityAction.READ_ARTIFACT
