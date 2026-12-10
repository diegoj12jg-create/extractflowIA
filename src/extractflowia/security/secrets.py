"""Authorize secret resolution before protected storage is contacted."""

from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Never, Protocol, SupportsIndex

from .credentials import (
    CredentialId,
    CredentialMetadata,
    CredentialReference,
    SecretAccess,
    SecretLocator,
)

VALIDATE_CREDENTIAL = "validate_credential"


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


class ActiveCredentialMetadataReader(Protocol):
    async def get_active(
        self, credential_id: CredentialId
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
        *,
        active_credentials: ActiveCredentialMetadataReader | None = None,
    ) -> None:
        self._credentials = credentials
        self._active_credentials = active_credentials
        self._authorization = authorization
        self._providers = dict(providers)

    async def resolve(
        self, reference: CredentialReference, access: SecretAccess
    ) -> SecretValue:
        if access.operation == VALIDATE_CREDENTIAL:
            raise SecretAccessDenied("Credential access denied")
        credential = await self._get_metadata(reference)
        if (
            credential is None
            or not self._matches_scope(credential, reference, access)
            or not credential.allows_new_use_at(datetime.now(UTC))
        ):
            raise SecretAccessDenied("Credential access denied")
        return await self._resolve_authorized(credential, access)

    async def resolve_active(
        self, credential_id: CredentialId, access: SecretAccess
    ) -> SecretValue:
        if access.operation == VALIDATE_CREDENTIAL:
            raise SecretAccessDenied("Credential access denied")
        if self._active_credentials is None:
            raise SecretUnavailable("Active credential lookup unavailable")
        try:
            credential = await self._active_credentials.get_active(credential_id)
        except Exception:
            raise SecretUnavailable("Active credential metadata unavailable") from None
        if (
            credential is None
            or credential.reference.id != credential_id
            or not self._matches_scope(credential, credential.reference, access)
            or not credential.allows_new_use_at(datetime.now(UTC))
        ):
            raise SecretAccessDenied("Credential access denied")
        return await self._resolve_authorized(credential, access)

    async def validate_staged(
        self,
        reference: CredentialReference,
        access: SecretAccess,
        validate: Callable[[SecretValue], Awaitable[bool]],
    ) -> CredentialMetadata:
        """Validate a staged secret through an authorized, trusted caller."""
        if access.operation != VALIDATE_CREDENTIAL:
            raise SecretAccessDenied("Credential validation denied")
        credential = await self._get_metadata(reference)
        if credential is None or not self._matches_scope(credential, reference, access):
            raise SecretAccessDenied("Credential validation denied")
        try:
            credential.record_validation(datetime.now(UTC))
        except ValueError:
            raise SecretAccessDenied("Credential validation denied") from None

        secret = await self._resolve_authorized(credential, access)
        try:
            if await validate(secret) is True:
                return credential.record_validation(datetime.now(UTC))
        except Exception:
            # The validator may include protected details in an exception.
            pass
        raise SecretUnavailable("Credential validation did not succeed") from None

    async def _resolve_authorized(
        self, credential: CredentialMetadata, access: SecretAccess
    ) -> SecretValue:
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
    def _matches_scope(
        credential: CredentialMetadata,
        reference: CredentialReference,
        access: SecretAccess,
    ) -> bool:
        return (
            credential.reference == reference
            and credential.category is access.category
            and credential.service_id == access.service_id
        )
