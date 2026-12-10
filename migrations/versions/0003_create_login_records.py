"""Add operational login accounts and bounded attempt counters."""

from alembic import op
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Integer,
    LargeBinary,
    Text,
    UniqueConstraint,
    Uuid,
)

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "login_accounts",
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
    op.create_table(
        "login_attempts",
        Column("key_digest", LargeBinary, primary_key=True),
        Column("attempt_count", Integer, nullable=False),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        CheckConstraint(
            "octet_length(key_digest) = 32", name="ck_login_attempts_digest_length"
        ),
        CheckConstraint("attempt_count > 0", name="ck_login_attempts_positive_count"),
    )


def downgrade() -> None:
    op.drop_table("login_attempts")
    op.drop_table("login_accounts")
