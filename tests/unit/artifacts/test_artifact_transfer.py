from io import BytesIO
from pathlib import Path

import pytest

from extractflowia.adapters.local_artifacts import LocalArtifactStore
from extractflowia.application.artifact_transfer import copy_verified_artifact
from extractflowia.ports.artifacts import ArtifactIntegrityError

PAYLOAD = b"transfer fixture"


@pytest.fixture
def endpoints(
    tmp_path: Path,
) -> tuple[LocalArtifactStore, LocalArtifactStore, Path, Path]:
    first, second = tmp_path / "source", tmp_path / "destination"
    first.mkdir(mode=0o700)
    second.mkdir(mode=0o700)
    return (
        LocalArtifactStore(first, max_bytes=128),
        LocalArtifactStore(second, max_bytes=128),
        first,
        second,
    )


def test_transfer_preserves_identity_and_repeated_copy_is_idempotent(
    endpoints: tuple[LocalArtifactStore, LocalArtifactStore, Path, Path],
) -> None:
    source, destination, first, second = endpoints
    reference = source.store(BytesIO(PAYLOAD))
    assert copy_verified_artifact(source, destination, reference) == reference
    assert copy_verified_artifact(source, destination, reference) == reference
    assert (first / reference.id.hex).read_bytes() == (
        second / reference.id.hex
    ).read_bytes()
    assert len(list(second.iterdir())) == 1


def test_transfer_never_overwrites_invalid_existing_destination(
    endpoints: tuple[LocalArtifactStore, LocalArtifactStore, Path, Path],
) -> None:
    source, destination, _, second = endpoints
    reference = source.store(BytesIO(PAYLOAD))
    destination.store(BytesIO(b"x" * len(PAYLOAD)), artifact_id=reference.id)
    with pytest.raises(ArtifactIntegrityError):
        copy_verified_artifact(source, destination, reference)
    assert (second / reference.id.hex).read_bytes() == b"x" * len(PAYLOAD)


def test_corrupt_source_is_rejected_before_any_destination_writes(
    endpoints: tuple[LocalArtifactStore, LocalArtifactStore, Path, Path],
) -> None:
    source, destination, first, second = endpoints
    reference = source.store(BytesIO(PAYLOAD))
    (first / reference.id.hex).write_bytes(b"x" * len(PAYLOAD))
    with pytest.raises(ArtifactIntegrityError):
        copy_verified_artifact(source, destination, reference)
    assert list(second.iterdir()) == []
