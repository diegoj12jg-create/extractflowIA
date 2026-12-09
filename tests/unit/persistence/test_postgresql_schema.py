from io import StringIO
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy.schema import CreateIndex, CreateTable

from extractflowia.adapters.postgresql.schema import metadata

ROOT = Path(__file__).resolve().parents[3]


def test_initial_migration_matches_adapter_schema_without_contacting_database() -> None:
    output = StringIO()
    config = Config(str(ROOT / "alembic.ini"), output_buffer=output)
    command.upgrade(config, "head", sql=True)

    sql = " ".join(output.getvalue().split())
    dialect = MigrationContext.configure(dialect_name="postgresql").dialect
    for table in metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert " ".join(ddl.split()) + ";" in sql
        for index in table.indexes:
            index_ddl = str(CreateIndex(index).compile(dialect=dialect))
            assert " ".join(index_ddl.split()) + ";" in sql

    assert sql.index("CREATE TABLE projects") < sql.index("CREATE TABLE entities")
    assert "FOREIGN KEY(project_id) REFERENCES projects (id)" in sql
    assert "BEGIN;" in sql and "COMMIT;" in sql
