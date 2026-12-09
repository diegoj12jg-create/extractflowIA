import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

from alembic.migration import MigrationContext
from sqlalchemy.ext.asyncio import AsyncSession

from extractflowia.adapters.postgresql.projects import _Entities
from extractflowia.domain.entities import Entity, ExternalIdentifier
from extractflowia.domain.identity import EntityId, ProjectId


def test_entity_repository_preserves_identity_and_scopes_the_select() -> None:
    project_id = ProjectId(uuid4())
    entity_id = EntityId(uuid4())
    timestamp = datetime(2026, 1, 1, tzinfo=UTC)
    entity = Entity(
        entity_id,
        project_id,
        "Example watershed",
        "watershed",
        timestamp,
        timestamp,
        ("Example basin",),
        (ExternalIdentifier("example registry", "region-1"),),
    )
    result = Mock()
    result.mappings.return_value.one_or_none.return_value = {
        "id": entity_id,
        "project_id": project_id,
        "name": entity.name,
        "entity_type": entity.entity_type,
        "created_at": entity.created_at,
        "updated_at": entity.updated_at,
        "aliases": list(entity.aliases),
        "external_ids": [{"namespace": "example registry", "value": "region-1"}],
    }
    session = AsyncMock(spec=AsyncSession)
    session.execute.return_value = result
    repository = _Entities(session)
    assert asyncio.run(repository.get(project_id, entity_id)) == entity

    statement = session.execute.await_args.args[0]
    dialect = MigrationContext.configure(dialect_name="postgresql").dialect
    compiled = statement.compile(dialect=dialect)
    assert "entities.id =" in str(compiled)
    assert "entities.project_id =" in str(compiled)
    assert set(compiled.params.values()) == {entity_id, project_id}
