import pytest

from extractflowia.application.configuration_limits import (
    ConfigurationLayer,
    ConfigurationLimitExceeded,
    ExecutionLimits,
    LimitAuthority,
    LimitField,
    resolve_execution_limits,
)


def test_resolution_uses_explicit_precedence_and_provenance() -> None:
    defaults = {
        ConfigurationLayer.TASK: ExecutionLimits(max_concurrency=2),
        ConfigurationLayer.SYSTEM: ExecutionLimits(
            request_timeout_ms=800, max_concurrency=5
        ),
        ConfigurationLayer.PROFILE: ExecutionLimits(max_concurrency=3),
        ConfigurationLayer.VARIABLE: ExecutionLimits(request_timeout_ms=950),
    }
    restrictions = {
        LimitAuthority.PROJECT: ExecutionLimits(
            request_timeout_ms=1200, max_output_tokens=200
        ),
        LimitAuthority.CONNECTION: ExecutionLimits(request_timeout_ms=1000),
        LimitAuthority.MODEL: ExecutionLimits(request_timeout_ms=1000),
    }
    resolved = resolve_execution_limits(defaults, restrictions)
    assert resolved == resolve_execution_limits(
        dict(reversed(defaults.items())), dict(reversed(restrictions.items()))
    )
    timeout, concurrency, tokens = resolved
    assert timeout.value == 950 and timeout.source is ConfigurationLayer.VARIABLE
    assert timeout.maximum == 1000
    assert timeout.enforced_by == (LimitAuthority.CONNECTION, LimitAuthority.MODEL)
    assert concurrency.value == 2 and concurrency.source is ConfigurationLayer.TASK
    assert tokens.value is None and tokens.source is None and tokens.maximum == 200


def test_explicit_override_does_not_bypass_mandatory_limits() -> None:
    with pytest.raises(ConfigurationLimitExceeded) as rejected:
        resolve_execution_limits(
            {ConfigurationLayer.EXECUTION: ExecutionLimits(max_output_tokens=101)},
            {
                LimitAuthority.SYSTEM: ExecutionLimits(max_output_tokens=200),
                LimitAuthority.PROJECT: ExecutionLimits(max_output_tokens=100),
            },
        )
    assert rejected.value.limit.field is LimitField.MAX_OUTPUT_TOKENS
    assert rejected.value.limit.enforced_by == (LimitAuthority.PROJECT,)
    assert rejected.value.limit.maximum == 100


@pytest.mark.parametrize("invalid", [True, 0, -1])
def test_invalid_values_are_rejected(invalid: int) -> None:
    with pytest.raises(ValueError, match="Invalid execution limit"):
        ExecutionLimits(max_output_tokens=invalid)
