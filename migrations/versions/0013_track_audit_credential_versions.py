"""Keep exact credential versions in current security audit records."""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

_TABLE = "security_audit_events"


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("credential_version", sa.BigInteger))
    op.add_column(_TABLE, sa.Column("previous_credential_version", sa.BigInteger))
    op.create_check_constraint(
        "ck_security_audit_credential_version",
        _TABLE,
        "credential_version IS NULL OR (credential_version > 0 AND resource_id IS NOT NULL "
        "AND action IN ('register_credential', 'validate_credential', 'activate_credential', "
        "'revoke_credential', 'rotate_credential'))",
    )
    op.create_check_constraint(
        "ck_security_audit_previous_credential_version",
        _TABLE,
        "previous_credential_version IS NULL OR (previous_credential_version > 0 "
        "AND credential_version IS NOT NULL AND previous_credential_version < credential_version "
        "AND action = 'rotate_credential' AND outcome = 'approved')",
    )


def downgrade() -> None:
    raise RuntimeError("Downgrading would remove recorded credential audit versions")
