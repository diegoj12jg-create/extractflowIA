"""Validate project membership and compile an effective extraction configuration."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from extractflowia.domain.extraction_profiles import (
    ExecutionSelection,
    ExtractionProfileReference,
)
from extractflowia.domain.identity import EntityId, ProjectId, VariableId
from extractflowia.domain.plugins import PluginReference
from extractflowia.ports.persistence import PersistenceUnavailable, ProjectPersistence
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

from .configuration_limits import (
    ConfigurationLayer,
    ConfigurationLimitExceeded,
    ExecutionLimits,
    LimitAuthority,
    LimitField,
    ResolvedLimit,
    resolve_execution_limits,
)
from .extraction_profiles import ExtractionProfiles
from .extraction_selection import InvalidExtractionSelection, SelectionIssue
from .plugin_catalog import AvailablePluginCatalog
from .plugin_resolution import PluginResolutionError, PluginResolutionIssue
from .profile_defaults import ProjectProfileDefaults
from .schema_compiler import (
    SchemaCompilationError,
    SchemaCompilationIssue,
    UnifiedSchema,
    compile_schema,
)

PREPARE_EXTRACTION = Permission("extraction", "prepare")


class PreflightIssue(StrEnum):
    ENTITY_SELECTION_INVALID = "entity_selection_invalid"
    ENTITY_UNAVAILABLE = "entity_unavailable"
    PROFILE_UNAVAILABLE = "profile_unavailable"
    LIMIT_UNSET = "limit_unset"


class ExtractionPreflightError(ValueError):
    def __init__(self, issue: PreflightIssue) -> None:
        self.issue = issue
        super().__init__(f"Extraction preflight failed ({issue.value})")


@dataclass(frozen=True, slots=True)
class PreparedSelection:
    plugins: frozenset[PluginReference]
    overrides: ExecutionSelection

    def __post_init__(self) -> None:
        if (
            self.overrides.plugins is not None
            and self.overrides.plugins != self.plugins
        ):
            raise ValueError(
                "Explicit plugin overrides must match the effective selection"
            )


@dataclass(frozen=True, slots=True)
class PreparedExtraction:
    project_id: ProjectId
    entity_ids: tuple[EntityId, ...]
    profile_id: UUID
    profile_version: str
    schema: UnifiedSchema
    limits: tuple[ResolvedLimit, ...]
    selection: PreparedSelection | None = None


class PreflightSeverity(StrEnum):
    BLOCKING = "blocking"
    WARNING = "warning"
    INFORMATION = "information"


class PreflightReadinessIssue(StrEnum):
    STORAGE_UNAVAILABLE = "storage_unavailable"
    LIMIT_EXCEEDED = "limit_exceeded"
    LOCAL_VALIDATION_PASSED = "local_validation_passed"
    EXTERNAL_CHECKS_PENDING = "external_checks_pending"


type DiagnosticIssue = (
    PreflightIssue
    | PreflightReadinessIssue
    | PluginResolutionIssue
    | SelectionIssue
    | SchemaCompilationIssue
)


@dataclass(frozen=True, slots=True)
class PreflightDiagnostic:
    severity: PreflightSeverity
    issue: DiagnosticIssue
    limit: LimitField | None = None
    missing_variables: tuple[VariableId, ...] = ()


@dataclass(frozen=True, slots=True)
class PreflightReport:
    prepared: PreparedExtraction | None
    diagnostics: tuple[PreflightDiagnostic, ...]


class ExecutionPreflight:
    def __init__(
        self,
        authorization: AuthorizationService,
        persistence: ProjectPersistence,
        audit: SecurityAuditStore,
        plugins: AvailablePluginCatalog,
        profiles: ExtractionProfiles,
        profile_defaults: ProjectProfileDefaults,
        *,
        framework_version: str,
    ) -> None:
        if not framework_version.strip():
            raise ValueError("A framework version is required")
        self._authorization = authorization
        self._persistence = persistence
        self._audit = audit
        self._plugins = plugins
        self._profiles = profiles
        self._profile_defaults = profile_defaults
        self._framework_version = framework_version

    async def prepare(
        self,
        actor: Principal,
        project_id: ProjectId,
        entity_ids: frozenset[EntityId],
        profile_reference: ExtractionProfileReference | None,
        selection: ExecutionSelection,
        *,
        defaults: Mapping[ConfigurationLayer, ExecutionLimits],
        restrictions: Mapping[LimitAuthority, ExecutionLimits],
        correlation_id: UUID,
    ) -> PreparedExtraction:
        """Validate local inputs without scheduling tasks or making provider calls."""
        await self._require(actor, project_id, correlation_id)
        if not 1 <= len(entity_ids) <= 10_000 or any(
            not isinstance(identifier, UUID) for identifier in entity_ids
        ):
            raise ExtractionPreflightError(PreflightIssue.ENTITY_SELECTION_INVALID)
        limits = resolve_execution_limits(defaults, restrictions)
        if any(limit.value is None for limit in limits):
            raise ExtractionPreflightError(PreflightIssue.LIMIT_UNSET)
        if profile_reference is None:
            profile_reference = await self._profile_defaults.get(
                actor, project_id, correlation_id=correlation_id
            )
            if profile_reference is None:
                raise ExtractionPreflightError(PreflightIssue.PROFILE_UNAVAILABLE)
        profile = await self._profiles.get(
            actor,
            profile_reference.id,
            profile_reference.version,
            correlation_id=correlation_id,
        )
        if profile is None:
            raise ExtractionPreflightError(PreflightIssue.PROFILE_UNAVAILABLE)
        schema = compile_schema(
            profile,
            selection,
            await self._plugins.available(),
            framework_version=self._framework_version,
        )
        async with self._persistence.transaction() as work:
            existing = await work.entities.existing_ids(project_id, entity_ids)
        if existing != entity_ids:
            raise ExtractionPreflightError(PreflightIssue.ENTITY_UNAVAILABLE)
        return PreparedExtraction(
            project_id,
            tuple(sorted(entity_ids)),
            profile.id,
            profile.version,
            schema,
            limits,
            PreparedSelection(
                profile.plugins if selection.plugins is None else selection.plugins,
                selection,
            ),
        )

    async def assess(
        self,
        actor: Principal,
        project_id: ProjectId,
        entity_ids: frozenset[EntityId],
        profile_reference: ExtractionProfileReference | None,
        selection: ExecutionSelection,
        *,
        defaults: Mapping[ConfigurationLayer, ExecutionLimits],
        restrictions: Mapping[LimitAuthority, ExecutionLimits],
        correlation_id: UUID,
    ) -> PreflightReport:
        """Report the first local blocker or an authorized, locally validated preview."""
        try:
            prepared = await self.prepare(
                actor,
                project_id,
                entity_ids,
                profile_reference,
                selection,
                defaults=defaults,
                restrictions=restrictions,
                correlation_id=correlation_id,
            )
        except (
            ExtractionPreflightError,
            PluginResolutionError,
            InvalidExtractionSelection,
        ) as error:
            diagnostic = PreflightDiagnostic(PreflightSeverity.BLOCKING, error.issue)
        except SchemaCompilationError as error:
            diagnostic = PreflightDiagnostic(
                PreflightSeverity.BLOCKING, error.issue, missing_variables=error.missing
            )
        except ConfigurationLimitExceeded as error:
            diagnostic = PreflightDiagnostic(
                PreflightSeverity.BLOCKING,
                PreflightReadinessIssue.LIMIT_EXCEEDED,
                limit=error.limit.field,
            )
        except PersistenceUnavailable:
            diagnostic = PreflightDiagnostic(
                PreflightSeverity.BLOCKING, PreflightReadinessIssue.STORAGE_UNAVAILABLE
            )
        else:
            return PreflightReport(
                prepared,
                (
                    PreflightDiagnostic(
                        PreflightSeverity.INFORMATION,
                        PreflightReadinessIssue.LOCAL_VALIDATION_PASSED,
                    ),
                    PreflightDiagnostic(
                        PreflightSeverity.WARNING,
                        PreflightReadinessIssue.EXTERNAL_CHECKS_PENDING,
                    ),
                ),
            )
        return PreflightReport(None, (diagnostic,))

    async def _require(
        self, actor: Principal, project_id: ProjectId, correlation_id: UUID
    ) -> None:
        try:
            await self._authorization.require(
                actor, PREPARE_EXTRACTION, AccessScope(ScopeKind.PROJECT, project_id)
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
                    SecurityAction.PREPARE_EXTRACTION,
                    AuditOutcome.DENIED,
                    correlation_id,
                    actor,
                    project_id,
                )
            )
        except Exception:
            pass
        raise AuthorizationDenied("Operation not authorized") from None
