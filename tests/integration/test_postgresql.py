"""Opt-in round trip against a dedicated loopback PostgreSQL test database."""

import asyncio
from datetime import UTC, datetime
from os import getenv
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import URL, Connection, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import create_async_engine

from extractflowia.adapters.postgresql.projects import PostgreSQLProjectPersistence
from extractflowia.domain.entities import Entity, ExternalIdentifier, Project
from extractflowia.domain.identity import EntityId, ProjectId
from extractflowia.ports.persistence import PersistenceConstraintViolation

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


def _upgrade(connection: Connection) -> None:
    config = Config(str(_ROOT / "alembic.ini"))
    config.attributes["connection"] = connection
    command.upgrade(config, "head")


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


def test_live_project_and_entity_transactions() -> None:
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
            async with engine.connect() as connection, connection.begin() as isolation:
                namespace = "extractflowia_case_" + uuid4().hex
                await connection.execute(text(f'CREATE SCHEMA "{namespace}"'))
                await connection.execute(
                    text(f'SET LOCAL search_path TO "{namespace}"')
                )
                assert (
                    await connection.scalar(text("SELECT current_schema()"))
                    == namespace
                )
                await connection.run_sync(_upgrade)

                persistence = PostgreSQLProjectPersistence(connection)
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
                    assert (
                        await work.entities.get(ProjectId(uuid4()), entity.id) is None
                    )

                uncommitted = Project(ProjectId(uuid4()), "Rolled back", now, now)
                orphan = Entity(
                    EntityId(uuid4()), ProjectId(uuid4()), "Orphan", "region", now, now
                )
                with pytest.raises(PersistenceConstraintViolation):
                    async with persistence.transaction() as work:
                        await work.projects.add(uncommitted)
                        await work.entities.add(orphan)
                async with persistence.transaction() as work:
                    assert await work.projects.get(uncommitted.id) is None
                    assert await work.entities.get(project.id, entity.id) == entity
                await isolation.rollback()
        finally:
            await engine.dispose()

    try:
        asyncio.run(scenario())
    except SQLAlchemyError:
        pytest.fail(
            "Unable to validate the dedicated local PostgreSQL test database",
            pytrace=False,
        )
