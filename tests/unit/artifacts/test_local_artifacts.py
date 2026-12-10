from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from shutil import copytree
from uuid import uuid4

import pytest

from extractflowia.adapters.local_artifacts import LocalArtifactStore
from extractflowia.ports.artifacts import (
    ArtifactId,
    ArtifactIntegrityError,
    ArtifactLimitExceeded,
    ArtifactReference,
    ArtifactStore,
    ArtifactUnavailable,
)

CONTENTS = b"example research artifact"


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    root = tmp_path / "artifacts"
    root.mkdir(mode=0o700)
    return root


@pytest.mark.parametrize("payload", [b"", CONTENTS, b"a" * 70_000])
def test_roundtrip_and_relocation_preserve_reference(
    directory: Path, payload: bytes
) -> None:
    store: ArtifactStore = LocalArtifactStore(directory, max_bytes=75_000)
    reference = store.store(BytesIO(payload))
    assert reference.size_bytes == len(payload)
    assert reference.sha256 == sha256(payload).hexdigest()
    assert str(directory) not in repr(reference)
    assert len(list(directory.iterdir())) == 1
    copied_store = LocalArtifactStore(
        copytree(directory, directory.parent / "copied"), max_bytes=75_000
    )
    with copied_store.open_verified(reference) as stream:
        assert stream.read() == payload


def test_exact_limit_accepts_short_reads_and_overflow_never_publishes(
    directory: Path,
) -> None:
    class ShortReads(BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            return super().read(2 if size is None or size < 0 else min(2, size))

    store = LocalArtifactStore(directory, max_bytes=4)
    source = ShortReads(b"123456")
    with pytest.raises(ArtifactLimitExceeded):
        store.store(source)
    assert source.tell() == 5
    assert list(directory.iterdir()) == []
    reference = store.store(ShortReads(b"1234"))
    with store.open_verified(reference) as stream:
        assert stream.read() == b"1234"


@pytest.mark.parametrize(
    "kind", ["missing", "tampered", "symlink", "wrong-digest", "wrong-size"]
)
def test_corruption_never_exposes_a_readable_stream(directory: Path, kind: str) -> None:
    store = LocalArtifactStore(directory, max_bytes=128)
    reference = store.store(BytesIO(CONTENTS))
    path = directory / reference.id.hex
    if kind == "missing":
        path.unlink()
    elif kind == "tampered":
        path.write_bytes(b"x" * len(CONTENTS))
    elif kind == "symlink":
        target = directory.parent / "other"
        target.write_bytes(CONTENTS)
        path.unlink()
        path.symlink_to(target)
    elif kind == "wrong-digest":
        reference = replace(reference, sha256="0" * 64)
    else:
        reference = replace(reference, size_bytes=len(CONTENTS) + 1)
    with pytest.raises(ArtifactIntegrityError) as failure:
        with store.open_verified(reference):
            pytest.fail("Invalid artifact became readable")
    assert str(directory) not in str(failure.value)
    assert failure.value.__context__ is None


def test_readable_snapshot_does_not_change_if_backing_file_is_later_modified(
    directory: Path,
) -> None:
    store = LocalArtifactStore(directory, max_bytes=128)
    reference = store.store(BytesIO(CONTENTS))
    with store.open_verified(reference) as snapshot:
        (directory / reference.id.hex).write_bytes(b"x" * len(CONTENTS))
        assert snapshot.read() == CONTENTS


def test_failed_write_removes_staging_and_hides_diagnostics(directory: Path) -> None:
    class BrokenStream(BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            raise OSError("private fixture detail")

    store = LocalArtifactStore(directory, max_bytes=128)
    with pytest.raises(ArtifactUnavailable) as failure:
        store.store(BrokenStream())
    assert "private fixture detail" not in str(failure.value)
    assert failure.value.__context__ is None
    assert list(directory.iterdir()) == []


def test_invalid_reference_is_rejected_before_storage_access() -> None:
    with pytest.raises(ValueError, match="digest"):
        ArtifactReference(ArtifactId(uuid4()), 0, "../fixture")
    with pytest.raises(ValueError, match="size"):
        ArtifactReference(ArtifactId(uuid4()), -1, "0" * 64)


def test_existing_artifact_is_never_overwritten_on_id_collision(
    directory: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact_id = uuid4()
    monkeypatch.setattr(
        "extractflowia.adapters.local_artifacts.uuid4", lambda: artifact_id
    )
    store = LocalArtifactStore(directory, max_bytes=128)
    first = store.store(BytesIO(CONTENTS))

    with pytest.raises(ArtifactUnavailable):
        store.store(BytesIO(b"replacement fixture"))

    with store.open_verified(first) as stream:
        assert stream.read() == CONTENTS
    assert [path.name for path in directory.iterdir()] == [artifact_id.hex]
