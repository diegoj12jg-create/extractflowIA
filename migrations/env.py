"""Run migrations offline or with a PostgreSQL connection supplied by the caller."""

from alembic import context
from sqlalchemy.engine import Connection

from extractflowia.adapters.postgresql.schema import metadata


def run() -> None:
    if context.is_offline_mode():
        context.configure(
            dialect_name="postgresql", target_metadata=metadata, literal_binds=True
        )
    else:
        connection = context.config.attributes.get("connection")
        if (
            not isinstance(connection, Connection)
            or connection.dialect.name != "postgresql"
        ):
            raise RuntimeError(
                "Online migration requires an authorized PostgreSQL connection"
            )
        context.configure(connection=connection, target_metadata=metadata)

    with context.begin_transaction():
        context.run_migrations()


run()
