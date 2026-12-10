"""Persist verified execution configuration without dispatching work."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import insert, select
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

from extractflowia.adapters.schema_snapshot import replay_schema_snapshot
from extractflowia.application.configuration_limits import (
    ConfigurationLayer,
    LimitAuthority,
    LimitField,
    ResolvedLimit,
)
from extractflowia.application.execution_preflight import (
    PreparedExtraction,
    PreparedSelection,
)
from extractflowia.domain.extraction_profiles import ExecutionSelection
from extractflowia.domain.identity import EntityId, ProjectId, SnapshotId, VariableId
from extractflowia.domain.plugins import PluginReference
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

from .schema import (
    execution_configuration_entities,
    execution_configurations,
    extraction_schema_snapshots,
)
from .security import security_audit_insert


class PostgreSQLExecutionConfigurations:
    def __init__(self, bind: AsyncEngine | AsyncConnection) -> None:
        if bind.dialect.name != "postgresql":
            raise ValueError("Execution configuration storage requires PostgreSQL")
        self._sessions = async_sessionmaker(
            bind, close_resets_only=False, join_transaction_mode="create_savepoint"
        )

    async def capture(
        self,
        snapshot_id: SnapshotId,
        prepared: PreparedExtraction,
        *,
        actor: Principal,
        correlation_id: UUID,
    ) -> bool:
        """Save once and reject any replay that would change the initial configuration."""
        if (
            not 1 <= len(prepared.entity_ids) <= 10_000
            or tuple(sorted(set(prepared.entity_ids))) != prepared.entity_ids
        ):
            raise ValueError(
                "Prepared configuration requires ordered, distinct entities"
            )
        project_id = prepared.project_id
        limits = [
            {
                "field": limit.field.value,
                "value": limit.value,
                "source": limit.source.name.lower()
                if limit.source is not None
                else None,
                "maximum": limit.maximum,
                "enforced_by": [authority.value for authority in limit.enforced_by],
            }
            for limit in prepared.limits
        ]
        selection = _write_selection(prepared.selection)
        columns = execution_configurations.c
        scope = (columns.project_id == project_id, columns.id == snapshot_id)
        try:
            async with self._sessions.begin() as session:
                created = await session.scalar(
                    postgres_insert(execution_configurations)
                    .values(
                        project_id=project_id,
                        id=snapshot_id,
                        schema_integrity_id=prepared.schema.integrity_id,
                        profile_id=prepared.profile_id,
                        profile_version=prepared.profile_version,
                        limits=limits,
                        selection=selection,
                    )
                    .on_conflict_do_nothing(
                        index_elements=[columns.project_id, columns.id]
                    )
                    .returning(columns.id)
                )
                if created is None:
                    result = await session.execute(
                        select(execution_configurations).where(*scope)
                    )
                    current = result.mappings().one()
                    if (
                        current["schema_integrity_id"] == prepared.schema.integrity_id
                        and current["profile_id"] == prepared.profile_id
                        and current["profile_version"] == prepared.profile_version
                        and current["limits"] == limits
                        and current["selection"] == selection
                        and await _member_ids(session, project_id, snapshot_id)
                        == prepared.entity_ids
                    ):
                        return False
                    raise PersistenceConstraintViolation(
                        "Execution configuration already exists with different data"
                    )
                await session.execute(
                    insert(execution_configuration_entities),
                    [
                        {
                            "project_id": project_id,
                            "configuration_id": snapshot_id,
                            "entity_id": entity_id,
                        }
                        for entity_id in prepared.entity_ids
                    ],
                )
                await session.execute(
                    security_audit_insert(
                        SecurityAuditEvent(
                            uuid4(),
                            datetime.now(UTC),
                            SecurityAction.CAPTURE_EXTRACTION_CONFIGURATION,
                            AuditOutcome.APPROVED,
                            correlation_id,
                            actor,
                            snapshot_id,
                        )
                    )
                )
                return True
        except IntegrityError:
            raise PersistenceUnavailable(
                "Execution configuration integrity could not be established"
            ) from None
        except SQLAlchemyError:
            raise PersistenceUnavailable(
                "Execution configuration could not be captured"
            ) from None

    async def get(
        self, project_id: ProjectId, snapshot_id: SnapshotId
    ) -> PreparedExtraction | None:
        configuration = execution_configurations.c
        schemas = extraction_schema_snapshots.c
        try:
            async with self._sessions.begin() as session:
                result = await session.execute(
                    select(execution_configurations, schemas.payload)
                    .join(
                        extraction_schema_snapshots,
                        (schemas.project_id == configuration.project_id)
                        & (schemas.integrity_id == configuration.schema_integrity_id),
                    )
                    .where(
                        configuration.project_id == project_id,
                        configuration.id == snapshot_id,
                    )
                )
                row = result.mappings().one_or_none()
                if row is None:
                    return None
                entities = await _member_ids(session, project_id, snapshot_id)
                if not entities:
                    raise ValueError("Stored configuration has no entities")
                return PreparedExtraction(
                    project_id,
                    entities,
                    row["profile_id"],
                    row["profile_version"],
                    replay_schema_snapshot(
                        row["payload"], expected_integrity_id=row["schema_integrity_id"]
                    ),
                    _read_limits(row["limits"]),
                    _read_selection(row["selection"]),
                )
        except (SQLAlchemyError, ValueError, KeyError, TypeError):
            raise PersistenceUnavailable(
                "Execution configuration could not be replayed"
            ) from None


async def _member_ids(
    session: AsyncSession, project_id: ProjectId, snapshot_id: SnapshotId
) -> tuple[EntityId, ...]:
    members = execution_configuration_entities.c
    rows = await session.execute(
        select(members.entity_id)
        .where(
            members.project_id == project_id, members.configuration_id == snapshot_id
        )
        .order_by(members.entity_id)
        .limit(10_001)
    )
    result = tuple(EntityId(row.entity_id) for row in rows)
    if len(result) > 10_000:
        raise PersistenceUnavailable("Stored configuration exceeds the entity limit")
    return result


def _read_limits(raw: object) -> tuple[ResolvedLimit, ...]:
    if not isinstance(raw, list) or len(raw) != len(LimitField):
        raise ValueError("Invalid configuration limit records")
    limits: list[ResolvedLimit] = []
    for field, entry in zip(LimitField, raw, strict=True):
        if not isinstance(entry, dict) or entry.get("field") != field.value:
            raise ValueError("Invalid configuration limit field")
        value, maximum = entry["value"], entry["maximum"]
        if (
            type(value) is not int
            or value < 1
            or (maximum is not None and (type(maximum) is not int or maximum < value))
        ):
            raise ValueError("Invalid configuration limit value")
        source = entry["source"]
        enforced = entry["enforced_by"]
        if not isinstance(source, str) or not isinstance(enforced, list):
            raise ValueError("Invalid configuration limit provenance")
        authorities = tuple(LimitAuthority(authority) for authority in enforced)
        if len(set(authorities)) != len(authorities) or bool(authorities) != (
            maximum is not None
        ):
            raise ValueError("Invalid configuration limit authorities")
        limits.append(
            ResolvedLimit(
                field, value, ConfigurationLayer[source.upper()], maximum, authorities
            )
        )
    return tuple(limits)


def _write_selection(selection: PreparedSelection | None) -> dict[str, object] | None:
    if selection is None:
        return None
    overrides = selection.overrides
    return {
        "version": 1,
        "plugins": [
            {"id": str(reference.id), "version": reference.version}
            for reference in sorted(
                selection.plugins,
                key=lambda reference: (reference.id, reference.version),
            )
        ],
        "overrides_plugins": overrides.plugins is not None,
        "include_variables": sorted(
            str(identifier) for identifier in overrides.include_variables
        ),
        "exclude_variables": sorted(
            str(identifier) for identifier in overrides.exclude_variables
        ),
    }


def _read_selection(raw: object) -> PreparedSelection | None:
    if raw is None:
        return None
    if (
        not isinstance(raw, dict)
        or raw.keys()
        != {
            "version",
            "plugins",
            "overrides_plugins",
            "include_variables",
            "exclude_variables",
        }
        or type(raw["version"]) is not int
        or raw["version"] != 1
        or type(raw["overrides_plugins"]) is not bool
        or not isinstance(raw["plugins"], list)
    ):
        raise ValueError("Invalid execution selection record")
    references: set[PluginReference] = set()
    for entry in raw["plugins"]:
        if (
            not isinstance(entry, dict)
            or entry.keys() != {"id", "version"}
            or not isinstance(entry["id"], str)
            or not isinstance(entry["version"], str)
        ):
            raise ValueError("Invalid execution selection plugin")
        references.add(PluginReference(UUID(entry["id"]), entry["version"]))
    if len(references) != len(raw["plugins"]):
        raise ValueError("Execution selection contains duplicate plugins")
    plugins = frozenset(references)
    return PreparedSelection(
        plugins,
        ExecutionSelection(
            plugins if raw["overrides_plugins"] else None,
            _read_variable_ids(raw["include_variables"]),
            _read_variable_ids(raw["exclude_variables"]),
        ),
    )


def _read_variable_ids(raw: object) -> frozenset[VariableId]:
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError("Invalid execution selection variables")
    identifiers = frozenset(VariableId(UUID(item)) for item in raw)
    if len(identifiers) != len(raw):
        raise ValueError("Execution selection contains duplicate variables")
    return identifiers
