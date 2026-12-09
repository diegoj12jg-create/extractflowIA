import stat
import zipfile
from dataclasses import replace
from io import BytesIO

import pytest

from extractflowia.security.zip_input import (
    InvalidZipInput,
    ZipLimits,
    ZipMember,
    inspect_zip,
)

LIMITS = ZipLimits(
    max_archive_bytes=8_192,
    max_members=10,
    max_member_bytes=128,
    max_expanded_bytes=256,
)


def _zip(*entries: tuple[str | zipfile.ZipInfo, bytes]) -> BytesIO:
    stream = BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for entry, payload in entries:
            archive.writestr(entry, payload)
    return stream


def test_inspects_workbook_container_without_extracting_or_moving_cursor() -> None:
    stream = _zip(
        ("[Content_Types].xml", b"<Types />"),
        ("xl/", b""),
        ("xl/workbook.xml", b"<workbook />"),
    )
    stream.seek(5)
    assert inspect_zip(stream, LIMITS) == (
        ZipMember("[Content_Types].xml", 9),
        ZipMember("xl/workbook.xml", 12),
    )
    assert stream.tell() == 5


@pytest.mark.parametrize(
    "name",
    [
        "../external",
        "/absolute",
        "xl/../escape",
        "xl//file",
        r"xl\file",
        "C:/file",
        "./content",
    ],
)
def test_rejects_unsafe_paths(name: str) -> None:
    with pytest.raises(InvalidZipInput, match="unsafe member path") as failure:
        inspect_zip(_zip((name, b"fixture")), LIMITS)
    assert name not in str(failure.value)


def test_rejects_symbolic_links_and_alternate_compression() -> None:
    link = zipfile.ZipInfo("xl/link")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(InvalidZipInput, match="non-regular file"):
        inspect_zip(_zip((link, b"../fixture")), LIMITS)

    entry = zipfile.ZipInfo("legacy")
    entry.compress_type = zipfile.ZIP_BZIP2
    with pytest.raises(InvalidZipInput, match="unsupported compression"):
        inspect_zip(_zip((entry, b"fixture")), LIMITS)


@pytest.mark.parametrize(
    ("names", "message"),
    [
        (("xl/workbook.xml", "XL/Workbook.xml"), "duplicate member paths"),
        (("café", "cafe\u0301"), "duplicate member paths"),
        (("xl", "xl/workbook.xml"), "directory path conflict"),
        (("xl/", "xl"), "duplicate member paths"),
    ],
)
def test_rejects_ambiguous_paths(names: tuple[str, str], message: str) -> None:
    with pytest.raises(InvalidZipInput, match=message):
        inspect_zip(
            _zip(*[(name, b"" if name.endswith("/") else b"x") for name in names]),
            LIMITS,
        )


@pytest.mark.parametrize(
    ("limits", "message"),
    [
        (replace(LIMITS, max_archive_bytes=10), "archive byte limit"),
        (replace(LIMITS, max_members=1), "member count limit"),
        (replace(LIMITS, max_member_bytes=3), "member byte limit"),
        (replace(LIMITS, max_expanded_bytes=7), "expanded byte limit"),
    ],
)
def test_enforces_archive_member_and_expanded_limits(
    limits: ZipLimits, message: str
) -> None:
    with pytest.raises(InvalidZipInput, match=message):
        inspect_zip(_zip(("first", b"1234"), ("second", b"5678")), limits)


def test_corrupt_archive_is_rejected_without_exposing_member_names() -> None:
    entry = zipfile.ZipInfo("confidential-fixture.txt")
    entry.compress_type = zipfile.ZIP_STORED
    stream = BytesIO(
        _zip((entry, b"verified fixture content"))
        .getvalue()
        .replace(b"verified fixture content", b"modified fixture content")
    )
    with pytest.raises(InvalidZipInput, match="Malformed or unreadable") as failure:
        inspect_zip(stream, LIMITS)
    assert failure.value.__context__ is None
    assert "confidential-fixture.txt" not in str(failure.value)
