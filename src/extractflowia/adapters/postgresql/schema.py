"""PostgreSQL metadata for the initial project and entity tables."""

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    MetaData,
    Table,
    Text,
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
