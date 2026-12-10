import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from extractflowia.adapters.local_artifacts import LocalArtifactStore
from extractflowia.application.artifacts import ArtifactRegistration
from extractflowia.domain.identity import ProjectId
from extractflowia.ports.artifacts import (
    ArtifactCatalog,
    ArtifactKind,
    ArtifactRecord,
    ArtifactUnavailable,
)


@pytest.mark.parametrize("same_reference", [True, False])
def test_losing_a_confirmation_race_only_accepts_an_identical_reference(
    tmp_path: Path, same_reference: bool
) -> None:
    directory = tmp_path / "artefacts"
    directory.mkdir(mode=0o700)
    store = LocalArtifactStore(directory, max_bytes=32)
    reference = store.store(BytesIO(b"fixture"))
    project = ProjectId(uuid4())
    pending = ArtifactRecord(
        reference.id,
        project,
        ArtifactKind.EVIDENCE,
        "text/plain",
        "fixture",
        datetime.now(UTC),
    )
    winner = replace(
        pending,
        reference=reference if same_reference else replace(reference, sha256="0" * 64),
    )
    catalog = AsyncMock(spec=ArtifactCatalog)
    catalog.find.side_effect = [pending, winner]
    catalog.confirm.return_value = False
    service = ArtifactRegistration(catalog, store, "fixture", max_concurrent_writes=1)

    if same_reference:
        assert asyncio.run(service.reconcile(project, reference)) == winner
    else:
        with pytest.raises(ArtifactUnavailable, match="could not be confirmed"):
            asyncio.run(service.reconcile(project, reference))
    catalog.confirm.assert_awaited_once_with(project, reference)
