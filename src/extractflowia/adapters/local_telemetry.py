"""Retain size-bounded JSON Lines telemetry in a dedicated private directory."""

import asyncio
import fcntl
import os
import stat
from pathlib import Path

from extractflowia.ports.observability import OperationalEvent

from .json_lines_telemetry import encode_event_line

_ACTIVE = "telemetry.jsonl"
_LOCK = ".telemetry.lock"
_MAX_ARCHIVES = 32


class LocalTelemetryDestination:
    """Append optional logs through one in-flight filesystem operation."""

    def __init__(self, directory: Path, *, segment_bytes: int, archives: int) -> None:
        if not directory.is_absolute():
            raise ValueError("Telemetry requires an absolute private directory")
        if type(segment_bytes) is not int or segment_bytes < 1:
            raise ValueError("Telemetry segment limit must be a positive integer")
        if type(archives) is not int or not 1 <= archives <= _MAX_ARCHIVES:
            raise ValueError(
                f"Telemetry archive count must be between 1 and {_MAX_ARCHIVES}"
            )
        self._directory = directory
        self._segment_bytes = segment_bytes
        self._archives = archives
        self._pending: asyncio.Task[None] | None = None

    async def write(self, event: OperationalEvent) -> None:
        payload = encode_event_line(event)
        if len(payload) > self._segment_bytes:
            raise ValueError("Telemetry event exceeds the segment size")
        if self._pending is not None and not self._pending.done():
            raise RuntimeError("A local telemetry write is still in progress")
        task = asyncio.create_task(asyncio.to_thread(self._append, payload))
        self._pending = task
        task.add_done_callback(self._finish_write)
        await asyncio.shield(task)

    def _finish_write(self, task: asyncio.Task[None]) -> None:
        if not task.cancelled():
            # Retrieve failures even if the waiting delivery has timed out.
            task.exception()
        if self._pending is task:
            self._pending = None

    def _append(self, payload: bytes) -> None:
        directory = os.open(
            self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            directory_info = os.fstat(directory)
            if directory_info.st_uid != os.geteuid() or directory_info.st_mode & 0o077:
                raise PermissionError(
                    "Telemetry directory must be private and owned by the runtime"
                )
            lock = self._open_file(directory, _LOCK)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                active = self._open_file(directory, _ACTIVE)
                try:
                    previous_size = os.fstat(active).st_size
                    if previous_size + len(payload) <= self._segment_bytes:
                        self._write_line(active, payload, previous_size)
                        return
                finally:
                    os.close(active)

                self._rotate(directory)
                active = self._open_file(directory, _ACTIVE)
                try:
                    self._write_line(active, payload, 0)
                finally:
                    os.close(active)
            finally:
                os.close(lock)
        finally:
            os.close(directory)

    @staticmethod
    def _open_file(directory: int, name: str) -> int:
        handle = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=directory,
        )
        try:
            _require_private_file(os.fstat(handle))
        except Exception:
            os.close(handle)
            raise
        return handle

    @staticmethod
    def _write_line(handle: int, payload: bytes, previous_size: int) -> None:
        if os.write(handle, payload) != len(payload):
            os.ftruncate(handle, previous_size)
            raise OSError("Telemetry line could not be written completely")

    def _rotate(self, directory: int) -> None:
        present: set[int] = set()
        for index in range(1, _MAX_ARCHIVES + 1):
            try:
                info = os.stat(
                    _archive_name(index), dir_fd=directory, follow_symlinks=False
                )
            except FileNotFoundError:
                continue
            _require_private_file(info)
            present.add(index)

        for index in sorted(present, reverse=True):
            if index >= self._archives:
                os.unlink(_archive_name(index), dir_fd=directory)
            else:
                os.replace(
                    _archive_name(index),
                    _archive_name(index + 1),
                    src_dir_fd=directory,
                    dst_dir_fd=directory,
                )
        os.replace(
            _ACTIVE, _archive_name(1), src_dir_fd=directory, dst_dir_fd=directory
        )


def _archive_name(index: int) -> str:
    return f"telemetry.{index:02d}.jsonl"


def _require_private_file(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink != 1
        or info.st_mode & 0o077
    ):
        raise PermissionError("Telemetry file must be private and owned by the runtime")
