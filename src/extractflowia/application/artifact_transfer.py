"""Copy verified content between pre-authorized stores without changing its identity."""

from extractflowia.ports.artifacts import (
    ArtifactAlreadyExists,
    ArtifactIntegrityError,
    ArtifactReference,
    ArtifactStore,
)


def copy_verified_artifact(
    source: ArtifactStore, destination: ArtifactStore, reference: ArtifactReference
) -> ArtifactReference:
    """Copy an immutable artifact inside an authorized migration workflow."""
    with source.open_verified(reference) as data:
        try:
            written = destination.store(data, artifact_id=reference.id)
        except ArtifactAlreadyExists:
            # A retry may find a previous copy. Never replace the existing content.
            pass
        else:
            if written != reference:
                raise ArtifactIntegrityError(
                    "Transferred content does not match its reference"
                )
    with destination.open_verified(reference):
        return reference
