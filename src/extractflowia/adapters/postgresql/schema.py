"""PostgreSQL metadata for operational records."""

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB

metadata = MetaData()

projects = Table(
    "projects",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("name", Text, nullable=False),
    Column("description", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("updated_at >= created_at", name="ck_projects_timestamp_order"),
)

entities = Table(
    "entities",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("project_id", Uuid, ForeignKey("projects.id"), nullable=False, index=True),
    Column("name", Text, nullable=False),
    Column("entity_type", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    Column("aliases", ARRAY(Text), nullable=False),
    Column("external_ids", JSONB, nullable=False),
    UniqueConstraint("project_id", "id", name="uq_entities_project_id"),
    CheckConstraint("updated_at >= created_at", name="ck_entities_timestamp_order"),
    CheckConstraint(
        "jsonb_typeof(external_ids) = 'array'", name="ck_entities_external_ids_array"
    ),
)


entity_external_identities = Table(
    "entity_external_identities",
    metadata,
    Column("project_id", Uuid, primary_key=True),
    Column("namespace_digest", LargeBinary, primary_key=True),
    Column("value_digest", LargeBinary, primary_key=True),
    Column("entity_id", Uuid),
    ForeignKeyConstraint(
        ["project_id"], ["projects.id"], name="fk_entity_external_identities_project"
    ),
    ForeignKeyConstraint(
        ["project_id", "entity_id"],
        ["entities.project_id", "entities.id"],
        name="fk_entity_external_identities_entity",
    ),
    CheckConstraint(
        "octet_length(namespace_digest) = 32 AND octet_length(value_digest) = 32",
        name="ck_entity_external_identities_digest_length",
    ),
)


entity_groups = Table(
    "entity_groups",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("project_id", Uuid, nullable=False),
    Column("name", Text, nullable=False),
    ForeignKeyConstraint(
        ["project_id"], ["projects.id"], name="fk_entity_groups_project"
    ),
    UniqueConstraint("project_id", "id", name="uq_entity_groups_project_id"),
)

entity_group_members = Table(
    "entity_group_members",
    metadata,
    Column("project_id", Uuid, primary_key=True),
    Column("group_id", Uuid, primary_key=True),
    Column("entity_id", Uuid, primary_key=True),
    ForeignKeyConstraint(
        ["project_id", "group_id"],
        ["entity_groups.project_id", "entity_groups.id"],
        name="fk_entity_group_members_group",
    ),
    ForeignKeyConstraint(
        ["project_id", "entity_id"],
        ["entities.project_id", "entities.id"],
        name="fk_entity_group_members_entity",
    ),
)

sessions = Table(
    "sessions",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("principal_id", Uuid, nullable=False, index=True),
    Column("token_digest", LargeBinary, nullable=False),
    Column("issued_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("revoked_at", DateTime(timezone=True)),
    UniqueConstraint("token_digest", name="uq_sessions_token_digest"),
    CheckConstraint(
        "octet_length(token_digest) = 32", name="ck_sessions_digest_length"
    ),
    CheckConstraint("expires_at > issued_at", name="ck_sessions_expiry_order"),
    CheckConstraint("revoked_at >= issued_at", name="ck_sessions_revocation_order"),
)

security_audit_events = Table(
    "security_audit_events",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("action", Text, nullable=False),
    Column("outcome", Text, nullable=False),
    Column("correlation_id", Uuid, nullable=False),
    Column("actor_id", Uuid),
    Column("actor_kind", Text),
    Column("resource_id", Uuid),
    Column("credential_version", BigInteger),
    Column("previous_credential_version", BigInteger),
    CheckConstraint(
        "(actor_id IS NULL) = (actor_kind IS NULL)", name="ck_security_audit_actor_pair"
    ),
    CheckConstraint(
        "actor_kind IN ('user', 'service')", name="ck_security_audit_actor_kind"
    ),
    CheckConstraint(
        "outcome IN ('approved', 'denied')", name="ck_security_audit_outcome"
    ),
    CheckConstraint(
        "credential_version IS NULL OR (credential_version > 0 AND resource_id IS NOT NULL "
        "AND action IN ('register_credential', 'validate_credential', 'activate_credential', "
        "'disable_credential', 'revoke_credential', 'rotate_credential'))",
        name="ck_security_audit_credential_version",
    ),
    CheckConstraint(
        "previous_credential_version IS NULL OR (previous_credential_version > 0 "
        "AND credential_version IS NOT NULL AND previous_credential_version < credential_version "
        "AND action = 'rotate_credential' AND outcome = 'approved')",
        name="ck_security_audit_previous_credential_version",
    ),
)

Index(
    "ix_security_audit_events_correlation_order",
    security_audit_events.c.correlation_id,
    security_audit_events.c.occurred_at,
    security_audit_events.c.id,
)


login_accounts = Table(
    "login_accounts",
    metadata,
    Column("principal_id", Uuid, primary_key=True),
    Column("login_name", Text, nullable=False),
    Column("password_hash", Text, nullable=False),
    Column("active", Boolean, nullable=False),
    UniqueConstraint("login_name", name="uq_login_accounts_login_name"),
    CheckConstraint(
        "char_length(login_name) BETWEEN 1 AND 254",
        name="ck_login_accounts_name_length",
    ),
)

login_attempts = Table(
    "login_attempts",
    metadata,
    Column("key_digest", LargeBinary, primary_key=True),
    Column("attempt_count", Integer, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    CheckConstraint(
        "octet_length(key_digest) = 32", name="ck_login_attempts_digest_length"
    ),
    CheckConstraint("attempt_count > 0", name="ck_login_attempts_positive_count"),
)


Index(
    "ix_login_attempts_expiry_digest",
    login_attempts.c.expires_at,
    login_attempts.c.key_digest,
)

role_grants = Table(
    "role_grants",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("principal_id", Uuid, nullable=False),
    Column("principal_kind", Text, nullable=False),
    Column("role_name", Text, nullable=False),
    Column("project_id", Uuid, ForeignKey("projects.id")),
    Column("granted_at", DateTime(timezone=True), nullable=False),
    Column("revoked_at", DateTime(timezone=True)),
    CheckConstraint(
        "principal_kind IN ('user', 'service')", name="ck_role_grants_principal_kind"
    ),
    CheckConstraint(
        "char_length(role_name) BETWEEN 1 AND 254", name="ck_role_grants_role_length"
    ),
    CheckConstraint("revoked_at >= granted_at", name="ck_role_grants_revocation_order"),
)
Index(
    "uq_role_grants_active_platform",
    role_grants.c.principal_kind,
    role_grants.c.principal_id,
    role_grants.c.role_name,
    unique=True,
    postgresql_where=text("revoked_at IS NULL AND project_id IS NULL"),
)
Index(
    "uq_role_grants_active_project",
    role_grants.c.principal_kind,
    role_grants.c.principal_id,
    role_grants.c.role_name,
    role_grants.c.project_id,
    unique=True,
    postgresql_where=text("revoked_at IS NULL AND project_id IS NOT NULL"),
)


artifact_records = Table(
    "artifact_records",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("project_id", Uuid, ForeignKey("projects.id"), nullable=False, index=True),
    Column("kind", Text, nullable=False),
    Column("media_type", Text, nullable=False),
    Column("store_name", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("size_bytes", BigInteger),
    Column("sha256", Text),
    Column("retired_at", DateTime(timezone=True)),
    CheckConstraint(
        "(size_bytes IS NULL) = (sha256 IS NULL)", name="ck_artifact_reference_pair"
    ),
    CheckConstraint("size_bytes >= 0", name="ck_artifact_reference_size"),
    CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_artifact_reference_sha256"),
)


Index(
    "ix_artifact_records_inventory",
    artifact_records.c.project_id,
    artifact_records.c.store_name,
    artifact_records.c.created_at,
    artifact_records.c.id,
)


artifact_holds = Table(
    "artifact_holds",
    metadata,
    Column("artifact_id", Uuid, ForeignKey("artifact_records.id"), primary_key=True),
    Column("holder_id", Uuid, primary_key=True),
    Column("kind", Text, primary_key=True),
    Column("released_at", DateTime(timezone=True)),
    CheckConstraint(
        "kind IN ('execution', 'history', 'recovery')", name="ck_artifact_holds_kind"
    ),
)


artifact_purges = Table(
    "artifact_purges",
    metadata,
    Column("artifact_id", Uuid, ForeignKey("artifact_records.id"), primary_key=True),
    Column("requested_at", DateTime(timezone=True), nullable=False),
    Column("completed_at", DateTime(timezone=True)),
    CheckConstraint("completed_at >= requested_at", name="ck_artifact_purge_order"),
)


variable_results = Table(
    "variable_results",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("project_id", Uuid, nullable=False),
    Column("entity_id", Uuid, nullable=False),
    Column("variable_id", Uuid, nullable=False),
    Column("variable_version", Text, nullable=False),
    Column("execution_id", Uuid, nullable=False),
    Column("value_kind", Text, nullable=False),
    Column("value", JSON, nullable=False),
    Column("evidence_ids", ARRAY(Uuid), nullable=False),
    Column("availability", Text, nullable=False),
    Column("processing", Text, nullable=False),
    Column("validation", Text, nullable=False),
    Column("consensus", Text, nullable=False),
    Column("acceptance", Text, nullable=False),
    Column("recovery", Text, nullable=False),
    Column("consensus_id", Uuid),
    Column("validation_id", Uuid),
    Column("confidence_id", Uuid),
    Column("revision_id", Uuid),
    Column("explanation", Text),
    Column("unit", Text),
    Column("currency", Text),
    Column("observation_scope", Text),
    Column("precision", BigInteger),
    Column("period_start", Date),
    Column("period_end", Date),
    Column("publication_date", Date),
    Column("availability_date", Date),
    Column("data_cutoff", DateTime(timezone=True)),
    Column("retrieved_at", DateTime(timezone=True)),
    Column("extracted_at", DateTime(timezone=True)),
    Column("validated_at", DateTime(timezone=True)),
    Column("revised_at", DateTime(timezone=True)),
    ForeignKeyConstraint(
        ["project_id", "entity_id"],
        ["entities.project_id", "entities.id"],
        name="fk_variable_results_project_entity",
    ),
    CheckConstraint(
        "(period_start IS NULL AND period_end IS NULL) OR "
        "(period_start IS NOT NULL AND period_end IS NOT NULL AND period_end >= period_start)",
        name="ck_variable_results_period",
    ),
)
Index(
    "ix_variable_results_project_entity_definition",
    variable_results.c.project_id,
    variable_results.c.entity_id,
    variable_results.c.variable_id,
    variable_results.c.variable_version,
    variable_results.c.id,
)


credential_versions = Table(
    "credential_versions",
    metadata,
    Column("credential_id", Uuid, primary_key=True),
    Column("version", BigInteger, primary_key=True),
    Column("category", Text, nullable=False),
    Column("service_id", Text, nullable=False),
    Column("provider", Text, nullable=False),
    Column("locator_key", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("registered_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True)),
    Column("validated_at", DateTime(timezone=True)),
    Column("revoked_at", DateTime(timezone=True)),
    CheckConstraint("version > 0", name="ck_credential_versions_positive"),
    CheckConstraint(
        "status IN ('staged', 'active', 'disabled')",
        name="ck_credential_versions_status",
    ),
    CheckConstraint(
        "status <> 'active' OR validated_at IS NOT NULL",
        name="ck_credential_versions_active_validated",
    ),
    CheckConstraint(
        "revoked_at IS NULL OR status = 'disabled'",
        name="ck_credential_versions_revoked_disabled",
    ),
)


extraction_schema_snapshots = Table(
    "extraction_schema_snapshots",
    metadata,
    Column("project_id", Uuid, ForeignKey("projects.id"), primary_key=True),
    Column("integrity_id", Text, primary_key=True),
    Column("payload", LargeBinary, nullable=False),
    CheckConstraint(
        "octet_length(payload) BETWEEN 1 AND 4194304",
        name="ck_schema_snapshot_payload_size",
    ),
    CheckConstraint(
        "integrity_id = pg_catalog.encode(pg_catalog.sha256(payload), 'hex')",
        name="ck_schema_snapshot_integrity",
    ),
)


execution_configurations = Table(
    "execution_configurations",
    metadata,
    Column("project_id", Uuid, primary_key=True),
    Column("id", Uuid, primary_key=True),
    Column("schema_integrity_id", Text, nullable=False),
    Column("profile_id", Uuid, nullable=False),
    Column("profile_version", Text, nullable=False),
    Column("limits", JSONB, nullable=False),
    Column("selection", JSONB(none_as_null=True)),
    CheckConstraint(
        "selection IS NULL OR jsonb_typeof(selection) = 'object'",
        name="ck_execution_configuration_selection",
    ),
    ForeignKeyConstraint(
        ["project_id", "schema_integrity_id"],
        [
            "extraction_schema_snapshots.project_id",
            "extraction_schema_snapshots.integrity_id",
        ],
        name="fk_execution_configuration_schema",
    ),
    CheckConstraint(
        "jsonb_typeof(limits) = 'array'", name="ck_execution_configuration_limits"
    ),
)

execution_configuration_entities = Table(
    "execution_configuration_entities",
    metadata,
    Column("project_id", Uuid, primary_key=True),
    Column("configuration_id", Uuid, primary_key=True),
    Column("entity_id", Uuid, primary_key=True),
    ForeignKeyConstraint(
        ["project_id", "configuration_id"],
        ["execution_configurations.project_id", "execution_configurations.id"],
        name="fk_execution_configuration_entity_snapshot",
    ),
    ForeignKeyConstraint(
        ["project_id", "entity_id"],
        ["entities.project_id", "entities.id"],
        name="fk_execution_configuration_entity_project",
    ),
)


plugin_versions = Table(
    "plugin_versions",
    metadata,
    Column("plugin_id", Uuid, primary_key=True),
    Column("version", Text, primary_key=True),
    Column("payload", LargeBinary, nullable=False),
    Column("active", Boolean, nullable=False, server_default=false()),
    CheckConstraint(
        "octet_length(payload) BETWEEN 1 AND 1048576",
        name="ck_plugin_version_payload_size",
    ),
)


variable_definition_claims = Table(
    "variable_definition_claims",
    metadata,
    Column("variable_id", Uuid, primary_key=True),
    Column("version", Text, primary_key=True),
    Column("plugin_id", Uuid, nullable=False),
    Column("plugin_version", Text, nullable=False),
    ForeignKeyConstraint(
        ["plugin_id", "plugin_version"],
        ["plugin_versions.plugin_id", "plugin_versions.version"],
        name="fk_variable_definition_claim_plugin",
    ),
)


extraction_profiles = Table(
    "extraction_profiles",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("version", Text, primary_key=True),
    Column("name", Text, nullable=False),
    Column("description", Text, nullable=False),
    Column("plugins", JSONB, nullable=False),
    Column("excluded_variables", JSONB, nullable=False),
    CheckConstraint(
        "jsonb_typeof(plugins) = 'array' AND jsonb_typeof(excluded_variables) = 'array'",
        name="ck_extraction_profiles_selection",
    ),
)


project_profile_defaults = Table(
    "project_profile_defaults",
    metadata,
    Column("project_id", Uuid, ForeignKey("projects.id"), primary_key=True),
    Column("profile_id", Uuid, nullable=False),
    Column("profile_version", Text, nullable=False),
    ForeignKeyConstraint(
        ["profile_id", "profile_version"],
        ["extraction_profiles.id", "extraction_profiles.version"],
        name="fk_project_profile_default_version",
    ),
)
