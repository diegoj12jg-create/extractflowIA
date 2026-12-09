"""Inspect bounded ZIP containers before format-specific import."""

import stat
import unicodedata
import zipfile
import zlib
from bisect import bisect_left
from dataclasses import dataclass
from typing import BinaryIO

_READ_CHUNK = 32 * 1024
_ALLOWED_COMPRESSION = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})


class InvalidZipInput(ValueError):
    """The archive cannot be safely passed to its format-specific parser."""


@dataclass(frozen=True, slots=True)
class ZipLimits:
    max_archive_bytes: int
    max_members: int
    max_member_bytes: int
    max_expanded_bytes: int

    def __post_init__(self) -> None:
        limits = (
            self.max_archive_bytes,
            self.max_members,
            self.max_member_bytes,
            self.max_expanded_bytes,
        )
        if any(type(limit) is not int or limit < 1 for limit in limits):
            raise ValueError("ZIP inspection limits must be positive integers")


@dataclass(frozen=True, slots=True)
class ZipMember:
    name: str
    size: int


def inspect_zip(stream: BinaryIO, limits: ZipLimits) -> tuple[ZipMember, ...]:
    """Inspect a seekable input without extracting files, then restore its position."""
    original_position = stream.tell()
    try:
        if stream.seek(0, 2) > limits.max_archive_bytes:
            raise InvalidZipInput("ZIP input exceeds the archive byte limit")
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            members = _validate_members(archive.infolist(), limits)
            return _check_contents(archive, members, limits)
    except InvalidZipInput:
        raise
    except (
        zipfile.BadZipFile,
        EOFError,
        OSError,
        RuntimeError,
        ValueError,
        zlib.error,
    ):
        # File errors and archive checks may include untrusted member names.
        pass
    finally:
        stream.seek(original_position)
    raise InvalidZipInput("Malformed or unreadable ZIP input")


def _validate_members(
    entries: list[zipfile.ZipInfo], limits: ZipLimits
) -> list[zipfile.ZipInfo]:
    if len(entries) > limits.max_members:
        raise InvalidZipInput("ZIP input exceeds the member count limit")

    seen: set[str] = set()
    files: dict[str, zipfile.ZipInfo] = {}
    declared_bytes = 0
    for entry in entries:
        parts = _member_parts(entry)
        key = "/".join(unicodedata.normalize("NFC", part).casefold() for part in parts)
        if key in seen:
            raise InvalidZipInput("ZIP input contains duplicate member paths")
        seen.add(key)
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if entry.compress_type not in _ALLOWED_COMPRESSION or entry.flag_bits & 1:
            raise InvalidZipInput(
                "ZIP input uses an unsupported compression or encryption method"
            )
        if entry.is_dir():
            if mode not in (0, stat.S_IFDIR) or entry.file_size != 0:
                raise InvalidZipInput("ZIP input has an invalid directory entry")
            continue
        if mode not in (0, stat.S_IFREG):
            raise InvalidZipInput("ZIP input contains a non-regular file")
        if entry.file_size > limits.max_member_bytes:
            raise InvalidZipInput("ZIP input exceeds a member byte limit")
        declared_bytes += entry.file_size
        if declared_bytes > limits.max_expanded_bytes:
            raise InvalidZipInput("ZIP input exceeds the expanded byte limit")
        files[key] = entry

    paths = sorted(seen)
    for key in files:
        prefix = key + "/"
        index = bisect_left(paths, prefix)
        if index < len(paths) and paths[index].startswith(prefix):
            raise InvalidZipInput(
                "ZIP input contains a file and directory path conflict"
            )
    return list(files.values())


def _member_parts(entry: zipfile.ZipInfo) -> list[str]:
    name = entry.filename
    if (
        name != entry.orig_filename
        or "\\" in name
        or ":" in name
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise InvalidZipInput("ZIP input contains an unsafe member path")
    parts = name.removesuffix("/").split("/")
    if any(not part or part.endswith((".", " ")) for part in parts):
        raise InvalidZipInput("ZIP input contains an unsafe member path")
    return parts


def _check_contents(
    archive: zipfile.ZipFile,
    members: list[zipfile.ZipInfo],
    limits: ZipLimits,
) -> tuple[ZipMember, ...]:
    expanded = 0
    verified: list[ZipMember] = []
    for entry in members:
        size = 0
        with archive.open(entry) as contents:
            while chunk := contents.read(_READ_CHUNK):
                size += len(chunk)
                expanded += len(chunk)
                if (
                    size > limits.max_member_bytes
                    or expanded > limits.max_expanded_bytes
                ):
                    raise InvalidZipInput("ZIP input exceeds the expanded byte limit")
        if size != entry.file_size:
            raise InvalidZipInput("ZIP member size does not match its metadata")
        verified.append(ZipMember(entry.filename, size))
    return tuple(verified)
