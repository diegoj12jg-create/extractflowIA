from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal, localcontext
from uuid import uuid4

import pytest

from extractflowia.application.cost_estimation import (
    CostEstimationError,
    CostEstimationIssue,
    estimate_cost,
)
from extractflowia.domain.pricing import (
    BillingDimension,
    BillingMetric,
    ConsumptionCategory,
    PricingReference,
    PricingScope,
    PricingVerification,
    PricingVersion,
    UnitTariff,
    UsageBound,
)

MOMENT = datetime(2026, 1, 1, tzinfo=UTC)
INPUT = BillingMetric(BillingDimension.INPUT_TOKENS, "token")
OUTPUT = BillingMetric(BillingDimension.OUTPUT_TOKENS, "token")
REQUEST = BillingMetric(BillingDimension.REQUESTS, "request")
TOOL = BillingMetric(BillingDimension.RESEARCH_TOOLS, "search")
USAGE = (
    UsageBound(INPUT, 1_000, 2_000),
    UsageBound(OUTPUT, 100, 600),
    UsageBound(REQUEST, 1, 1),
    UsageBound(TOOL, 0, 2),
)


def _pricing() -> PricingVersion:
    return PricingVersion(
        PricingReference(uuid4(), "v2"),
        PricingScope(uuid4(), uuid4(), uuid4()),
        ConsumptionCategory.INFERENCE,
        "EUR",
        MOMENT,
        "Synthetic tariff fixture",
        PricingVerification.VERIFIED,
        (
            UnitTariff(INPUT, Decimal("3"), 6),
            UnitTariff(OUTPUT, Decimal("15"), 6),
            UnitTariff(REQUEST, Decimal("0.01")),
            UnitTariff(TOOL, Decimal("0.002")),
        ),
        MOMENT + timedelta(days=1),
    )


def test_estimate_preserves_prices_and_uses_maxima_and_margin() -> None:
    pricing = _pricing()
    with localcontext() as caller:
        caller.prec = 2
        result = estimate_cost(
            pricing,
            pricing.scope,
            pricing.category,
            USAGE,
            at=MOMENT,
            safety_margin=Decimal("0.10"),
        )
    assert result.pricing == pricing.reference
    assert result.currency == "EUR"
    assert result.expected == Decimal("0.0145")
    assert result.maximum == Decimal("0.0319")


def test_fractional_reservation_rounds_up_and_verified_zero_stays_zero() -> None:
    pricing = replace(_pricing(), tariffs=(UnitTariff(INPUT, Decimal("1E-12"), 9),))
    usage = (UsageBound(INPUT, 1, 1),)
    result = estimate_cost(pricing, pricing.scope, pricing.category, usage, at=MOMENT)
    assert result.expected == Decimal(0)
    assert result.maximum == Decimal("1E-12")
    free = replace(pricing, tariffs=(UnitTariff(INPUT, Decimal(0)),))
    assert estimate_cost(free, free.scope, free.category, usage, at=MOMENT).maximum == 0


def test_estimation_blocks_missing_unverified_or_inapplicable_tariffs() -> None:
    pricing = _pricing()
    for terms, at, usage, issue in (
        (None, MOMENT, USAGE, CostEstimationIssue.PRICING_UNAVAILABLE),
        (
            replace(pricing, verification=PricingVerification.UNVERIFIED),
            MOMENT,
            USAGE,
            CostEstimationIssue.PRICING_UNVERIFIED,
        ),
        (
            pricing,
            MOMENT + timedelta(days=1),
            USAGE,
            CostEstimationIssue.PRICING_INAPPLICABLE,
        ),
        (pricing, MOMENT, USAGE[:-1], CostEstimationIssue.BILLING_COVERAGE_INCOMPLETE),
        (
            pricing,
            MOMENT,
            USAGE + USAGE[:1],
            CostEstimationIssue.BILLING_COVERAGE_INCOMPLETE,
        ),
    ):
        with pytest.raises(CostEstimationError) as blocked:
            estimate_cost(terms, pricing.scope, pricing.category, usage, at=at)
        assert blocked.value.issue is issue
    with pytest.raises(CostEstimationError) as wrong_connection:
        estimate_cost(
            pricing,
            replace(pricing.scope, connection_id=uuid4()),
            pricing.category,
            USAGE,
            at=MOMENT,
        )
    assert wrong_connection.value.issue is CostEstimationIssue.PRICING_INAPPLICABLE
