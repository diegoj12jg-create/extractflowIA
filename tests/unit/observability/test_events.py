import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from typing import cast
from uuid import UUID, uuid4

import pytest

from extractflowia.domain.identity import ExecutionId, ProviderRequestId, TaskId
from extractflowia.ports.observability import (
    Component,
    OperationalEvent,
    OperationalEventType,
    OperationContext,
    Severity,
)


def test_correlated_records_keep_distinct_context_and_omit_absent_fields() -> None:
    context = OperationContext(uuid4(), execution_id=ExecutionId(uuid4()))
    task_context = replace(context, task_id=TaskId(uuid4()))
    request_context = replace(task_context, request_id=ProviderRequestId(uuid4()))
    stamp = datetime(2026, 1, 1, 6, tzinfo=timezone(timedelta(hours=-5)))
    first = OperationalEvent(
        uuid4(),
        stamp,
        Severity.INFO,
        OperationalEventType.STORAGE_READY,
        Component.STORAGE,
        context,
    )
    second = replace(first, id=uuid4(), context=request_context, duration_ms=0)
    documents = [json.loads(json.dumps(item.as_document())) for item in (first, second)]
    assert (
        documents[0]["correlation_id"]
        == documents[1]["correlation_id"]
        == str(context.correlation_id)
    )
    assert documents[1]["execution_id"] == str(context.execution_id)
    assert documents[1]["task_id"] == str(task_context.task_id)
    assert documents[1]["request_id"] == str(request_context.request_id)
    assert (
        len(
            {
                documents[1][key]
                for key in ("event_id", "correlation_id", "execution_id", "request_id")
            }
        )
        == 4
    )
    assert documents[1]["timestamp"] == stamp.astimezone(UTC).isoformat()
    assert documents[1]["duration_ms"] == 0
    assert {"task_id", "request_id", "duration_ms"}.isdisjoint(documents[0])


def test_untrusted_diagnostic_text_cannot_be_serialized_as_controlled_fields() -> None:
    synthetic_secret = "fixture secret"
    with pytest.raises(ValueError, match="identifiers must be UUIDs") as invalid_id:
        OperationContext(cast(UUID, synthetic_secret))
    with pytest.raises(
        ValueError, match="Invalid operational event fields"
    ) as invalid_type:
        OperationalEvent(
            uuid4(),
            datetime.now(UTC),
            Severity.INFO,
            cast(OperationalEventType, synthetic_secret),
            Component.STORAGE,
            OperationContext(uuid4()),
        )
    assert synthetic_secret not in str(invalid_id.value)
    assert synthetic_secret not in str(invalid_type.value)
