"""PostgreSQL metadata for operational records."""

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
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
    CheckConstraint("updated_at >= created_at", name="ck_entities_timestamp_order"),
    CheckConstraint(
        "jsonb_typeof(external_ids) = 'array'", name="ck_entities_external_ids_array"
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
    Column("correlation_id", Uuid, nullable=False, index=True),
    Column("actor_id", Uuid),
    Column("actor_kind", Text),
    Column("resource_id", Uuid),
    CheckConstraint(
        "(actor_id IS NULL) = (actor_kind IS NULL)", name="ck_security_audit_actor_pair"
    ),
    CheckConstraint(
        "actor_kind IN ('user', 'service')", name="ck_security_audit_actor_kind"
    ),
    CheckConstraint(
        "outcome IN ('approved', 'denied')", name="ck_security_audit_outcome"
    ),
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
