import asyncio
import os
from pathlib import Path

import pytest

from extractflowia.adapters.mounted_secrets import (
    MOUNTED_PROVIDER,
    MountedSecretProvider,
)
from extractflowia.security.credentials import SecretLocator
from extractflowia.security.secrets import SecretUnavailable

LOCATOR = SecretLocator(MOUNTED_PROVIDER, "connection")


def test_mount_reads_exact_bytes_for_each_bound_version(tmp_path: Path) -> None:
    (tmp_path / "secret-v1").write_bytes(b"first")
    (tmp_path / "secret-v2").write_bytes(b"second\n")
    provider = MountedSecretProvider(
        tmp_path,
        {("connection", 1): "secret-v1", ("connection", 2): "secret-v2"},
        max_bytes=7,
    )
    assert asyncio.run(provider.resolve(LOCATOR, 1)).reveal() == b"first"
    assert asyncio.run(provider.resolve(LOCATOR, 2)).reveal() == b"second\n"
    with pytest.raises(SecretUnavailable):
        asyncio.run(provider.resolve(LOCATOR, 3))


@pytest.mark.parametrize("name", ["../other", "/other", "directory/other", ".", ".."])
def test_mount_rejects_non_leaf_file_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="inside the mount"):
        MountedSecretProvider(tmp_path, {("connection", 1): name})


def test_mount_rejects_reusing_a_file_for_another_version(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="distinct filename"):
        MountedSecretProvider(
            tmp_path, {("connection", 1): "secret", ("connection", 2): "secret"}
        )


@pytest.mark.parametrize(
    "kind", ["empty", "large", "missing", "directory", "fifo", "symlink"]
)
def test_mount_rejects_unusable_files_without_path_disclosure(
    tmp_path: Path, kind: str
) -> None:
    mount = tmp_path / "mount"
    mount.mkdir()
    path = mount / "secret"
    if kind == "empty":
        path.touch()
    elif kind == "large":
        path.write_bytes(b"oversized fixture")
    elif kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        target = tmp_path / "outside"
        target.write_bytes(b"1234")
        path.symlink_to(target)

    provider = MountedSecretProvider(mount, {("connection", 1): "secret"}, max_bytes=4)
    with pytest.raises(
        SecretUnavailable, match="Mounted credential unavailable"
    ) as failure:
        asyncio.run(provider.resolve(LOCATOR, 1))
    assert failure.value.__context__ is None


def test_mount_directory_itself_cannot_be_a_symbolic_link(tmp_path: Path) -> None:
    mount = tmp_path / "mount"
    mount.mkdir()
    (mount / "secret").write_bytes(b"fixture")
    link = tmp_path / "link"
    link.symlink_to(mount, target_is_directory=True)
    provider = MountedSecretProvider(link, {("connection", 1): "secret"})
    with pytest.raises(SecretUnavailable):
        asyncio.run(provider.resolve(LOCATOR, 1))
