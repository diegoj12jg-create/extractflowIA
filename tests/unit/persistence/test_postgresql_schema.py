from io import StringIO
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy.schema import CreateIndex, CreateTable

from extractflowia.adapters.postgresql.schema import metadata

ROOT = Path(__file__).resolve().parents[3]


def test_migrations_match_adapter_schema_without_contacting_database() -> None:
    output = StringIO()
    config = Config(str(ROOT / "alembic.ini"), output_buffer=output)
    command.upgrade(config, "head", sql=True)

    sql = " ".join(output.getvalue().split())
    dialect = MigrationContext.configure(dialect_name="postgresql").dialect
    for table in metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        expected = " ".join(ddl.split()) + ";"
        if table.name == "security_audit_events":
            assert (
                "ALTER TABLE security_audit_events ADD COLUMN resource_id UUID;" in sql
            )
            expected = expected.replace("resource_id UUID, ", "")
        if table.name == "artifact_records":
            assert (
                "ALTER TABLE artifact_records ADD COLUMN retired_at TIMESTAMP WITH TIME ZONE;"
                in sql
            )
            expected = expected.replace("retired_at TIMESTAMP WITH TIME ZONE, ", "")
        if table.name == "entities":
            assert (
                "ALTER TABLE entities ADD CONSTRAINT uq_entities_project_id UNIQUE (project_id, id);"
                in sql
            )
            expected = expected.replace(
                "CONSTRAINT uq_entities_project_id UNIQUE (project_id, id), ", ""
            )
        assert expected in sql
        for index in table.indexes:
            index_ddl = str(CreateIndex(index).compile(dialect=dialect))
            assert " ".join(index_ddl.split()) + ";" in sql

    assert sql.index("CREATE TABLE projects") < sql.index("CREATE TABLE entities")
    assert "FOREIGN KEY(project_id) REFERENCES projects (id)" in sql
    assert "BEGIN;" in sql and "COMMIT;" in sql
