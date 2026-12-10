"""PostgreSQL metadata for operational records."""

from sqlalchemy import (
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
