"""Estimate expected cost and conservative exposure before economic authorization."""

from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_CEILING, ROUND_HALF_EVEN, Context, Decimal, localcontext
from enum import StrEnum

from extractflowia.domain.pricing import (
    ConsumptionCategory,
    PricingReference,
    PricingScope,
    PricingVerification,
    PricingVersion,
    UsageBound,
)
from extractflowia.domain.temporal import timestamp_utc

_AMOUNT_QUANTUM = Decimal("0.000000000001")


class CostEstimationIssue(StrEnum):
    PRICING_UNAVAILABLE = "pricing_unavailable"
    PRICING_UNVERIFIED = "pricing_unverified"
    PRICING_INAPPLICABLE = "pricing_inapplicable"
    BILLING_COVERAGE_INCOMPLETE = "billing_coverage_incomplete"


class CostEstimationError(ValueError):
    def __init__(self, issue: CostEstimationIssue) -> None:
        self.issue = issue
        super().__init__(f"Economic exposure could not be estimated ({issue.value})")


@dataclass(frozen=True, slots=True)
class CostEstimate:
    pricing: PricingReference
    currency: str
    expected: Decimal
    maximum: Decimal


def estimate_cost(
    pricing: PricingVersion | None,
    scope: PricingScope,
    category: ConsumptionCategory,
    usage: tuple[UsageBound, ...],
    *,
    at: datetime,
    safety_margin: Decimal = Decimal(0),
) -> CostEstimate:
    """Price operation-specific usage bounds in the original billing currency."""
    if (
        not isinstance(safety_margin, Decimal)
        or not safety_margin.is_finite()
        or not 0 <= safety_margin <= 10
        or not isinstance(exponent := safety_margin.as_tuple().exponent, int)
        or exponent < -6
    ):
        raise ValueError("Safety margin requires a decimal fraction from zero to ten")
    if pricing is None:
        raise CostEstimationError(CostEstimationIssue.PRICING_UNAVAILABLE)
    if pricing.verification is not PricingVerification.VERIFIED:
        raise CostEstimationError(CostEstimationIssue.PRICING_UNVERIFIED)
    moment = timestamp_utc(at)
    if (
        pricing.scope != scope
        or pricing.category is not category
        or moment < pricing.effective_at
        or (pricing.expires_at is not None and moment >= pricing.expires_at)
    ):
        raise CostEstimationError(CostEstimationIssue.PRICING_INAPPLICABLE)

    bounds = {bound.metric: bound for bound in usage}
    if len(bounds) != len(usage) or bounds.keys() != {
        tariff.metric for tariff in pricing.tariffs
    }:
        raise CostEstimationError(CostEstimationIssue.BILLING_COVERAGE_INCOMPLETE)

    # Bounded operands and powers of ten keep intermediate arithmetic exact.
    with localcontext(Context(prec=64)):
        expected = Decimal(0)
        maximum = Decimal(0)
        for tariff in pricing.tariffs:
            bound = bounds[tariff.metric]
            rate = (
                tariff.price.scaleb(-tariff.unit_scale) if tariff.price else Decimal(0)
            )
            expected += rate * bound.expected
            maximum += rate * bound.maximum
        return CostEstimate(
            pricing.reference,
            pricing.currency,
            expected.quantize(_AMOUNT_QUANTUM, rounding=ROUND_HALF_EVEN),
            (maximum * (1 + safety_margin)).quantize(
                _AMOUNT_QUANTUM, rounding=ROUND_CEILING
            ),
        )
