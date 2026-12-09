# ExtractFlowIA

ExtractFlowIA is a domain-independent framework for AI-assisted research, extraction, validation and structured datasets. It is designed to turn information from different sources into structured records with evidence that can be reviewed.

## Current status

The Python foundation is available, including a repeatable local setup, package build and smoke test. The extraction workflow is in development.

## Local development

Use Python 3.12 and uv. From the repository root, synchronize the environment and run the quality checks with the repository dependency lockfile.

```sh
uv sync --locked
uv run --locked ruff format --check src tests migrations
uv run --locked ruff check src tests migrations
uv run --locked mypy
uv run --locked pytest
uv build
```

The initial smoke test checks that the installed package can be imported and that its distribution metadata matches the package name. The build produces a source distribution and wheel under `dist/`. These checks require neither credentials nor external AI calls.


Inspect the initial PostgreSQL migration as SQL without connecting to a database.

```sh
uv run --locked alembic upgrade head --sql
```

For the live integration check, provide `EXTRACTFLOWIA_TEST_POSTGRES_URL` in your
shell with a `postgresql+psycopg` connection to the dedicated `extractflowia_test`
database on `127.0.0.1` or `::1`. The test applies migrations inside an isolated
transaction and rolls back its schema and records.

```sh
uv run --locked pytest -q tests/integration/test_postgresql.py
```
