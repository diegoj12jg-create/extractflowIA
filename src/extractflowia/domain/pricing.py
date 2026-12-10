"""Versioned economic terms and bounded usage for one service operation."""

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from uuid import UUID

from .temporal import timestamp_utc

MAX_BILLING_QUANTITY = 10**12


class BillingDimension(StrEnum):
    INPUT_TOKENS = "input_tokens"
    OUTPUT_TOKENS = "output_tokens"
    REASONING_TOKENS = "reasoning_tokens"
    CACHED_TOKENS = "cached_tokens"
    REQUESTS = "requests"
    RESEARCH_TOOLS = "research_tools"
    BATCH = "batch"
    MULTIMODAL = "multimodal"
    INFERENCE_TIME = "inference_time"
    ADDITIONAL = "additional"


class ConsumptionCategory(StrEnum):
    INFERENCE = "inference"
    RESEARCH = "research"
    CONSENSUS = "consensus"
    VALIDATION = "validation"
    RECOVERY = "recovery"
    STORAGE = "storage"
    INFRASTRUCTURE = "infrastructure"
    ADDITIONAL = "additional"


class PricingVerification(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"


@dataclass(frozen=True, slots=True)
class PricingScope:
    service_id: UUID
    model_id: UUID | None = None
    connection_id: UUID | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.service_id, UUID) or any(
            item is not None and not isinstance(item, UUID)
            for item in (self.model_id, self.connection_id)
        ):
            raise ValueError(
                "Pricing scope requires stable service and optional model and connection IDs"
            )


@dataclass(frozen=True, slots=True)
class PricingReference:
    id: UUID
    version: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, UUID) or not self.version.strip():
            raise ValueError("Pricing requires an ID and version")


@dataclass(frozen=True, slots=True)
class BillingMetric:
    dimension: BillingDimension
    unit: str

    def __post_init__(self) -> None:
        if not isinstance(self.dimension, BillingDimension) or not self.unit.strip():
            raise ValueError("A billing metric requires a dimension and unit")


@dataclass(frozen=True, slots=True)
class UnitTariff:
    metric: BillingMetric
    price: Decimal
    unit_scale: int = 0

    def __post_init__(self) -> None:
        if (
            not isinstance(self.price, Decimal)
            or not self.price.is_finite()
            or self.price < 0
            or self.price > MAX_BILLING_QUANTITY
            or not isinstance(exponent := self.price.as_tuple().exponent, int)
            or exponent < -12
        ):
            raise ValueError(
                "Unit price requires a non-negative decimal with at most twelve fractional digits"
            )
        if type(self.unit_scale) is not int or not 0 <= self.unit_scale <= 9:
            raise ValueError(
                "Billing unit scale must be a power-of-ten exponent from zero to nine"
            )


@dataclass(frozen=True, slots=True)
class PricingVersion:
    reference: PricingReference
    scope: PricingScope
    category: ConsumptionCategory
    currency: str
    effective_at: datetime
    source: str
    verification: PricingVerification
    tariffs: tuple[UnitTariff, ...]
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if (
            len(self.currency) != 3
            or not self.currency.isascii()
            or not self.currency.isalpha()
            or not self.currency.isupper()
            or not self.source.strip()
            or not isinstance(self.category, ConsumptionCategory)
            or not isinstance(self.verification, PricingVerification)
        ):
            raise ValueError(
                "Pricing requires currency, source, category, and verification metadata"
            )
        if not self.tariffs or len({tariff.metric for tariff in self.tariffs}) != len(
            self.tariffs
        ):
            raise ValueError("Pricing requires distinct billing metrics")
        effective = timestamp_utc(self.effective_at)
        object.__setattr__(self, "effective_at", effective)
        if self.expires_at is not None:
            expires = timestamp_utc(self.expires_at)
            if expires <= effective:
                raise ValueError("Pricing expiration must follow its effective time")
            object.__setattr__(self, "expires_at", expires)


@dataclass(frozen=True, slots=True)
class UsageBound:
    metric: BillingMetric
    expected: int
    maximum: int

    def __post_init__(self) -> None:
        if (
            type(self.expected) is not int
            or type(self.maximum) is not int
            or not 0 <= self.expected <= self.maximum <= MAX_BILLING_QUANTITY
        ):
            raise ValueError(
                "A usage bound requires ordered non-negative integer quantities"
            )
