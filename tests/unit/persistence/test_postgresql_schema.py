from io import StringIO
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy.schema import AddConstraint, CheckConstraint, CreateIndex, CreateTable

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
            for column in ("credential_version", "previous_credential_version"):
                assert (
                    f"ALTER TABLE security_audit_events ADD COLUMN {column} BIGINT;"
                    in sql
                )
                expected = expected.replace(f" {column} BIGINT,", "")
            for constraint in table.constraints:
                if not isinstance(
                    constraint, CheckConstraint
                ) or constraint.name not in {
                    "ck_security_audit_credential_version",
                    "ck_security_audit_previous_credential_version",
                }:
                    continue
                ddl = " ".join(
                    str(AddConstraint(constraint).compile(dialect=dialect)).split()
                )
                assert ddl + ";" in sql
                expected = expected.replace(", " + ddl.split(" ADD ", 1)[1], "")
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
        if table.name == "execution_configurations":
            assert (
                "ALTER TABLE execution_configurations ADD COLUMN selection JSONB;"
                in sql
            )
            expected = expected.replace("selection JSONB, ", "")
            constraint = next(
                item
                for item in table.constraints
                if item.name == "ck_execution_configuration_selection"
            )
            ddl = " ".join(
                str(AddConstraint(constraint).compile(dialect=dialect)).split()
            )
            assert ddl + ";" in sql
            expected = expected.replace(", " + ddl.split(" ADD ", 1)[1], "")
        assert expected in sql
        for index in table.indexes:
            index_ddl = str(CreateIndex(index).compile(dialect=dialect))
            assert " ".join(index_ddl.split()) + ";" in sql

    assert sql.index("CREATE TABLE projects") < sql.index("CREATE TABLE entities")
    assert "FOREIGN KEY(project_id) REFERENCES projects (id)" in sql
    assert "BEGIN;" in sql and "COMMIT;" in sql
