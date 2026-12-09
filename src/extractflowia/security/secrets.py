"""Authorize secret resolution before protected storage is contacted."""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Never, Protocol, SupportsIndex

from .credentials import (
    CredentialMetadata,
    CredentialReference,
    SecretAccess,
    SecretLocator,
)


class SecretValue:
    """A sensitive value exposed only through an explicit runtime call."""

    __slots__ = ("__value",)

    def __init__(self, value: bytes) -> None:
        if not isinstance(value, bytes) or not value:
            raise ValueError("A secret must contain non-empty bytes")
        self.__value = value

    def reveal(self) -> bytes:
        """Return the value for immediate use by an authorized adapter."""
        return self.__value

    def __repr__(self) -> str:
        return "SecretValue(<redacted>)"

    def __reduce_ex__(self, protocol: SupportsIndex) -> Never:
        raise TypeError("Secret values cannot be serialized")


class SecretAccessDenied(PermissionError):
    """The requested credential cannot be resolved for this operation."""


class SecretUnavailable(RuntimeError):
    """An authorized credential could not be retrieved safely."""


class CredentialMetadataReader(Protocol):
    async def get(
        self, reference: CredentialReference
    ) -> CredentialMetadata | None: ...


class SecretAuthorization(Protocol):
    async def allows(
        self, access: SecretAccess, credential: CredentialMetadata
    ) -> bool: ...


class SecretProvider(Protocol):
    async def resolve(self, locator: SecretLocator, version: int) -> SecretValue: ...


class SecretManager:
    """Resolve one credential version for a specific authorized operation."""

    def __init__(
        self,
        credentials: CredentialMetadataReader,
        authorization: SecretAuthorization,
        providers: Mapping[str, SecretProvider],
    ) -> None:
        self._credentials = credentials
        self._authorization = authorization
        self._providers = dict(providers)

    async def resolve(
        self, reference: CredentialReference, access: SecretAccess
    ) -> SecretValue:
        credential = await self._get_metadata(reference)
        if credential is None or not self._matches(credential, reference, access):
            raise SecretAccessDenied("Credential access denied")
        if not await self._is_authorized(access, credential):
            raise SecretAccessDenied("Credential access denied")

        provider = self._providers.get(credential.locator.provider)
        if provider is None:
            raise SecretUnavailable("Authorized credential unavailable")
        try:
            secret = await provider.resolve(
                credential.locator, credential.reference.version
            )
            if isinstance(secret, SecretValue):
                return secret
        except Exception:
            # Adapter diagnostics may include credentials or infrastructure details.
            pass
        raise SecretUnavailable("Authorized credential unavailable")

    async def _get_metadata(
        self, reference: CredentialReference
    ) -> CredentialMetadata | None:
        try:
            return await self._credentials.get(reference)
        except Exception:
            pass
        raise SecretUnavailable("Credential metadata unavailable")

    async def _is_authorized(
        self, access: SecretAccess, credential: CredentialMetadata
    ) -> bool:
        try:
            return await self._authorization.allows(access, credential) is True
        except Exception:
            pass
        raise SecretAccessDenied("Credential access denied")

    @staticmethod
    def _matches(
        credential: CredentialMetadata,
        reference: CredentialReference,
        access: SecretAccess,
    ) -> bool:
        return (
            credential.reference == reference
            and credential.category is access.category
            and credential.service_id == access.service_id
            and credential.revoked_at is None
            and (
                credential.expires_at is None
                or credential.expires_at > datetime.now(UTC)
            )
        )
