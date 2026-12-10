"""Allow versioned audit records for local credential disablement."""

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

_TABLE = "security_audit_events"
_CONSTRAINT = "ck_security_audit_credential_version"
_OLD_ACTIONS = (
    "'register_credential', 'validate_credential', 'activate_credential', "
    "'revoke_credential', 'rotate_credential'"
)


def _replace_check(actions: str) -> None:
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "credential_version IS NULL OR (credential_version > 0 AND resource_id IS NOT NULL "
        f"AND action IN ({actions}))",
    )


def upgrade() -> None:
    _replace_check(
        _OLD_ACTIONS.replace(
            "'revoke_credential'", "'disable_credential', 'revoke_credential'"
        )
    )


def downgrade() -> None:
    _replace_check(_OLD_ACTIONS)
