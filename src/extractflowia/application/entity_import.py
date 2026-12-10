"""Map tabular entity input into a preview with row-specific validation results."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from extractflowia.domain.entities import ExternalIdentifier

_MAX_FIELD_CHARS = 4096


class InvalidEntityImport(ValueError):
    """The file or its column mapping cannot produce a reliable preview."""


@dataclass(frozen=True, slots=True)
class IdentifierColumn:
    column: str
    namespace: str


@dataclass(frozen=True, slots=True)
class EntityColumnMapping:
    name: str
    entity_type: str
    identifiers: tuple[IdentifierColumn, ...]

    def __post_init__(self) -> None:
        columns = (
            self.name,
            self.entity_type,
            *(item.column for item in self.identifiers),
        )
        namespaces = tuple(item.namespace for item in self.identifiers)
        if (
            not namespaces
            or not all(
                value and value == value.strip() for value in (*columns, *namespaces)
            )
            or len(set(columns)) != len(columns)
            or len(set(namespaces)) != len(namespaces)
        ):
            raise InvalidEntityImport(
                "Entity import requires distinct columns and identifier namespaces"
            )


@dataclass(frozen=True, slots=True)
class EntityDraft:
    name: str
    entity_type: str
    external_ids: tuple[ExternalIdentifier, ...]

    def __post_init__(self) -> None:
        values = tuple((item.namespace, item.value) for item in self.external_ids)
        if (
            not self.name.strip()
            or not self.entity_type.strip()
            or _validate_fields(self.name, self.entity_type, values) is not None
        ):
            raise InvalidEntityImport("Invalid entity registration draft")


@dataclass(frozen=True, slots=True)
class EntitySourceRow:
    number: int
    cells: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EntityImportCandidate:
    row_number: int
    draft: EntityDraft


class EntityImportIssue(StrEnum):
    WRONG_COLUMN_COUNT = "wrong_column_count"
    MISSING_NAME = "missing_name"
    MISSING_ENTITY_TYPE = "missing_entity_type"
    MISSING_IDENTIFIER = "missing_identifier"
    INVALID_FIELD = "invalid_field"
    DUPLICATE_IDENTIFIER = "duplicate_identifier"


@dataclass(frozen=True, slots=True)
class EntityImportProblem:
    row_number: int
    issue: EntityImportIssue


@dataclass(frozen=True, slots=True)
class EntityImportPreview:
    candidates: tuple[EntityImportCandidate, ...]
    problems: tuple[EntityImportProblem, ...]


def preview_entity_rows(
    header: tuple[str, ...],
    rows: Iterable[EntitySourceRow],
    mapping: EntityColumnMapping,
) -> EntityImportPreview:
    positions = {label.strip(): index for index, label in enumerate(header)}
    if "" in positions or len(positions) != len(header):
        raise InvalidEntityImport("Entity import headers must be nonempty and unique")
    try:
        name_index = positions[mapping.name]
        type_index = positions[mapping.entity_type]
        id_indexes = tuple(
            (positions[item.column], item.namespace) for item in mapping.identifiers
        )
    except KeyError:
        raise InvalidEntityImport("A mapped entity column is missing") from None

    drafts: list[EntityImportCandidate] = []
    problems: list[EntityImportProblem] = []
    identifiers: Counter[ExternalIdentifier] = Counter()
    for row in rows:
        if len(row.cells) != len(header):
            problems.append(
                EntityImportProblem(row.number, EntityImportIssue.WRONG_COLUMN_COUNT)
            )
            continue
        name = row.cells[name_index].strip()
        entity_type = row.cells[type_index].strip()
        values = tuple(
            (namespace, row.cells[index].strip()) for index, namespace in id_indexes
        )
        if issue := _validate_fields(name, entity_type, values):
            problems.append(EntityImportProblem(row.number, issue))
            continue

        external_ids = tuple(
            ExternalIdentifier(namespace, value) for namespace, value in values if value
        )
        identifiers.update(external_ids)
        drafts.append(
            EntityImportCandidate(
                row.number, EntityDraft(name, entity_type, external_ids)
            )
        )

    candidates: list[EntityImportCandidate] = []
    for candidate in drafts:
        if any(
            identifiers[identifier] > 1 for identifier in candidate.draft.external_ids
        ):
            problems.append(
                EntityImportProblem(
                    candidate.row_number, EntityImportIssue.DUPLICATE_IDENTIFIER
                )
            )
        else:
            candidates.append(candidate)
    return EntityImportPreview(
        tuple(candidates), tuple(sorted(problems, key=lambda item: item.row_number))
    )


def _validate_fields(
    name: str, entity_type: str, identifiers: tuple[tuple[str, str], ...]
) -> EntityImportIssue | None:
    if not name:
        return EntityImportIssue.MISSING_NAME
    if not entity_type:
        return EntityImportIssue.MISSING_ENTITY_TYPE
    if not any(value for _, value in identifiers):
        return EntityImportIssue.MISSING_IDENTIFIER
    if any(
        len(value) > _MAX_FIELD_CHARS or "\0" in value
        for value in (name, entity_type, *(value for _, value in identifiers))
    ):
        return EntityImportIssue.INVALID_FIELD
    return None
