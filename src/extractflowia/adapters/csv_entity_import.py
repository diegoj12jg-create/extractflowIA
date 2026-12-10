"""Read bounded UTF-8 CSV inputs for entity registration previews."""

import csv
from collections.abc import Iterator
from io import StringIO
from typing import BinaryIO

from extractflowia.application.entity_import import (
    EntityColumnMapping,
    EntityImportPreview,
    EntitySourceRow,
    InvalidEntityImport,
    preview_entity_rows,
)
from extractflowia.security.config_input import read_utf8


def preview_entity_csv(
    stream: BinaryIO,
    mapping: EntityColumnMapping,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    max_rows: int = 10_000,
) -> EntityImportPreview:
    """Parse without writing records or interpreting cell text as expressions."""
    if type(max_rows) is not int or max_rows < 1:
        raise ValueError("Entity import row limit must be a positive integer")
    text = read_utf8(stream, max_bytes, "CSV", InvalidEntityImport).removeprefix(
        "\ufeff"
    )
    reader = csv.reader(StringIO(text, newline=""), strict=True)

    def source_rows() -> Iterator[EntitySourceRow]:
        for index in range(max_rows + 1):
            number = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                return
            if index == max_rows:
                raise InvalidEntityImport("CSV input exceeds the row limit")
            if row:
                yield EntitySourceRow(number, tuple(row))

    try:
        header = next(reader, None)
        if not header:
            raise InvalidEntityImport("CSV input requires a header row")
        return preview_entity_rows(tuple(header), source_rows(), mapping)
    except csv.Error:
        raise InvalidEntityImport("Malformed CSV input") from None
