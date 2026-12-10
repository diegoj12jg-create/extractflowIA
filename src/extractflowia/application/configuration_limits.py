"""Resolve typed execution defaults within independently authorized limits."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum


class ConfigurationLayer(IntEnum):
    SYSTEM = 1
    PROJECT = 2
    PROVIDER_MODEL = 3
    PROFILE = 4
    EXECUTION = 5
    TASK = 6
    VARIABLE = 7


class LimitAuthority(StrEnum):
    SYSTEM = "system"
    PROJECT = "project"
    CONNECTION = "connection"
    MODEL = "model"
    SECURITY = "security"


class LimitField(StrEnum):
    REQUEST_TIMEOUT_MS = "request_timeout_ms"
    MAX_CONCURRENCY = "max_concurrency"
    MAX_OUTPUT_TOKENS = "max_output_tokens"


@dataclass(frozen=True, slots=True)
class ExecutionLimits:
    request_timeout_ms: int | None = None
    max_concurrency: int | None = None
    max_output_tokens: int | None = None

    def __post_init__(self) -> None:
        for field in LimitField:
            value = self.get(field)
            if value is not None and (type(value) is not int or value < 1):
                raise ValueError(f"Invalid execution limit ({field.value})")

    def get(self, field: LimitField) -> int | None:
        match field:
            case LimitField.REQUEST_TIMEOUT_MS:
                return self.request_timeout_ms
            case LimitField.MAX_CONCURRENCY:
                return self.max_concurrency
            case LimitField.MAX_OUTPUT_TOKENS:
                return self.max_output_tokens


@dataclass(frozen=True, slots=True)
class ResolvedLimit:
    field: LimitField
    value: int | None
    source: ConfigurationLayer | None
    maximum: int | None
    enforced_by: tuple[LimitAuthority, ...]


class ConfigurationLimitExceeded(ValueError):
    def __init__(self, limit: ResolvedLimit) -> None:
        self.limit = limit
        super().__init__(
            f"Effective configuration exceeds a mandatory limit ({limit.field.value})"
        )


def resolve_execution_limits(
    defaults: Mapping[ConfigurationLayer, ExecutionLimits],
    restrictions: Mapping[LimitAuthority, ExecutionLimits],
) -> tuple[ResolvedLimit, ...]:
    """Preserve the winning defaults and the tightest independently supplied caps."""
    if any(not isinstance(layer, ConfigurationLayer) for layer in defaults) or any(
        not isinstance(authority, LimitAuthority) for authority in restrictions
    ):
        raise ValueError("Invalid configuration precedence source")
    return tuple(_resolve(field, defaults, restrictions) for field in LimitField)


def _resolve(
    field: LimitField,
    defaults: Mapping[ConfigurationLayer, ExecutionLimits],
    restrictions: Mapping[LimitAuthority, ExecutionLimits],
) -> ResolvedLimit:
    value = None
    source = None
    for layer in reversed(ConfigurationLayer):
        settings = defaults.get(layer)
        if settings is not None and (candidate := settings.get(field)) is not None:
            value, source = candidate, layer
            break

    bounds = {
        authority: bound
        for authority, settings in restrictions.items()
        if (bound := settings.get(field)) is not None
    }
    maximum = min(bounds.values(), default=None)
    enforced_by = tuple(
        sorted(authority for authority, bound in bounds.items() if bound == maximum)
    )
    resolved = ResolvedLimit(field, value, source, maximum, enforced_by)
    if value is not None and maximum is not None and value > maximum:
        raise ConfigurationLimitExceeded(resolved)
    return resolved
