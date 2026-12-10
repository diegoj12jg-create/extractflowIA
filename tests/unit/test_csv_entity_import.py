from io import BytesIO

import pytest

from extractflowia.adapters.csv_entity_import import preview_entity_csv
from extractflowia.application.entity_import import (
    EntityColumnMapping,
    EntityImportIssue,
    EntityImportProblem,
    IdentifierColumn,
    InvalidEntityImport,
)

MAPPING = EntityColumnMapping(
    "subject",
    "category",
    (IdentifierColumn("external", "registry"), IdentifierColumn("secondary", "local")),
)


def test_csv_preview_returns_valid_drafts_and_ordered_row_problems() -> None:
    document = (
        "\ufeffexternal,subject,category,secondary\r\n"
        '001,"Research site, north",region,\r\n'
        ",Station,sensor,S-1\r\n"
        '002,"Multi\r\nline label",region,\r\n'
        "001,Duplicate,region,\r\n"
        "003,,region,\r\n"
        "004,No type,,\r\n"
        ",No identity,region,\r\n"
        "005,Incomplete\r\n"
        "006,=Literal text,region,\r\n"
    )
    preview = preview_entity_csv(BytesIO(document.encode()), MAPPING)
    assert [item.row_number for item in preview.candidates] == [3, 4, 11]
    assert preview.candidates[0].draft.external_ids[0].namespace == "local"
    assert preview.candidates[1].draft.external_ids[0].value == "002"
    assert preview.candidates[2].draft.name == "=Literal text"
    assert preview.problems == (
        EntityImportProblem(2, EntityImportIssue.DUPLICATE_IDENTIFIER),
        EntityImportProblem(6, EntityImportIssue.DUPLICATE_IDENTIFIER),
        EntityImportProblem(7, EntityImportIssue.MISSING_NAME),
        EntityImportProblem(8, EntityImportIssue.MISSING_ENTITY_TYPE),
        EntityImportProblem(9, EntityImportIssue.MISSING_IDENTIFIER),
        EntityImportProblem(10, EntityImportIssue.WRONG_COLUMN_COUNT),
    )


@pytest.mark.parametrize(
    "document",
    (
        b"subject,subject,category,secondary\n",
        b"subject,category,secondary\n",
        b'subject,category,external,secondary\n"unclosed protected fixture',
        b"\xff",
    ),
)
def test_invalid_csv_structure_fails_without_echoing_source(document: bytes) -> None:
    with pytest.raises(InvalidEntityImport) as error:
        preview_entity_csv(BytesIO(document), MAPPING)
    assert "protected fixture" not in str(error.value)


def test_csv_preview_enforces_row_and_byte_limits() -> None:
    document = (
        b"subject,category,external,secondary\nOne,region,001,\nTwo,region,002,\n"
    )
    with pytest.raises(InvalidEntityImport, match="row limit"):
        preview_entity_csv(BytesIO(document), MAPPING, max_rows=1)
    with pytest.raises(InvalidEntityImport, match="byte limit"):
        preview_entity_csv(BytesIO(document), MAPPING, max_bytes=len(document) - 1)
    assert (
        len(preview_entity_csv(BytesIO(document), MAPPING, max_rows=2).candidates) == 2
    )


def test_operator_can_choose_one_duplicate_without_selecting_invalid_rows() -> None:
    preview = preview_entity_csv(
        BytesIO(
            b"subject,category,external,secondary\n"
            b"First,region,001,\n"
            b"Second,region,001,\n"
            b"Invalid,,002,\n"
            b"Unselected,region,003,\n"
        ),
        MAPPING,
    )
    assert [row.row_number for row in preview.conflicting_candidates] == [2, 3]
    selected = preview.select(frozenset({3}))
    assert [row.draft.name for row in selected.candidates] == ["Second"]
    assert [issue.row_number for issue in selected.problems] == [2, 4]
    with pytest.raises(InvalidEntityImport, match="duplicate identifiers"):
        preview.select(frozenset({2, 3}))
    with pytest.raises(InvalidEntityImport, match="unavailable rows"):
        preview.select(frozenset({4}))
