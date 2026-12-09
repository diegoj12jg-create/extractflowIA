"""Resolve versioned encryption keys through a separate authorized credential scope."""

from collections.abc import Mapping

from .credentials import CredentialCategory, CredentialReference, SecretAccess
from .encryption import CredentialEncryptionKey
from .secrets import SecretManager, SecretUnavailable


class ManagedEncryptionKeys:
    """Read key material through a manager independent of the encrypted record store."""

    def __init__(
        self,
        manager: SecretManager,
        access: SecretAccess,
        references: Mapping[int, CredentialReference],
    ) -> None:
        if access.category is not CredentialCategory.ENCRYPTION:
            raise ValueError("Encryption keys require an encryption credential scope")
        self._references = dict(references)
        if any(type(version) is not int or version < 1 for version in self._references):
            raise ValueError("Encryption key versions must be positive integers")
        if len(set(self._references.values())) != len(self._references):
            raise ValueError(
                "Each key version requires a distinct credential reference"
            )
        self._manager = manager
        self._access = access

    async def get(self, version: int) -> CredentialEncryptionKey | None:
        if type(version) is not int:
            return None
        reference = self._references.get(version)
        if reference is None:
            return None
        material = await self._manager.resolve(reference, self._access)
        try:
            return CredentialEncryptionKey(version, material)
        except ValueError:
            pass
        raise SecretUnavailable("Encryption key unavailable")
