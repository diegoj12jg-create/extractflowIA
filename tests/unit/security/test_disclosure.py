from dataclasses import replace

import pytest

from extractflowia.security.disclosure import (
    DataCategory,
    DisclosureDenied,
    DisclosureField,
    DisclosurePolicy,
    DisclosureRule,
    DisclosureTarget,
)

TARGET = DisclosureTarget("research-account", "summarize")
PUBLIC_SNIPPET = DisclosureField(DataCategory.PUBLIC, b"example text")
POLICY = DisclosurePolicy(
    {TARGET: DisclosureRule({"snippet": frozenset({DataCategory.PUBLIC})})}
)


def test_only_the_configured_payload_fields_are_returned() -> None:
    assert POLICY.authorize(TARGET, {"snippet": PUBLIC_SNIPPET}) == {
        "snippet": b"example text"
    }


@pytest.mark.parametrize(
    "target",
    [
        replace(TARGET, connection_id="another-account"),
        replace(TARGET, operation="store"),
    ],
)
def test_policy_does_not_transfer_authority_to_other_connections_or_operations(
    target: DisclosureTarget,
) -> None:
    with pytest.raises(DisclosureDenied, match="not authorized"):
        POLICY.authorize(target, {"snippet": PUBLIC_SNIPPET})


@pytest.mark.parametrize(
    "fields", [{}, {"snippet": PUBLIC_SNIPPET, "extra": PUBLIC_SNIPPET}]
)
def test_requested_fields_must_match_the_operation(
    fields: dict[str, DisclosureField],
) -> None:
    with pytest.raises(DisclosureDenied, match="do not match"):
        POLICY.authorize(TARGET, fields)


@pytest.mark.parametrize(
    "category",
    [DataCategory.CREDENTIAL, DataCategory.INTERNAL, DataCategory.PERSONAL],
)
def test_outbound_errors_and_field_repr_exclude_data(category: DataCategory) -> None:
    item = DisclosureField(category, b"restricted fixture")
    with pytest.raises(DisclosureDenied, match="prohibited") as error:
        POLICY.authorize(TARGET, {"snippet": item})
    assert "restricted fixture" not in repr(item)
    assert "restricted fixture" not in str(error.value)


def test_credentials_cannot_be_authorized_by_configuration() -> None:
    with pytest.raises(ValueError, match="Invalid data category"):
        DisclosureRule({"snippet": frozenset({DataCategory.CREDENTIAL})})


def test_public_data_still_requires_explicit_disclosure_permission() -> None:
    rules = {"snippet": frozenset({DataCategory.CONFIDENTIAL})}
    policy = DisclosurePolicy({TARGET: DisclosureRule(rules)})
    rules["snippet"] = frozenset({DataCategory.PUBLIC})
    with pytest.raises(DisclosureDenied):
        policy.authorize(TARGET, {"snippet": PUBLIC_SNIPPET})
