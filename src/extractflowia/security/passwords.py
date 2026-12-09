"""Argon2id password hashing and bounded verification for application accounts."""

from dataclasses import dataclass, field
from enum import StrEnum

from argon2 import PasswordHasher, Type, extract_parameters
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import ARGON2_VERSION

_MAX_PASSWORD_BYTES = 1024
_MAX_HASH_LENGTH = 512
_MIN_VERIFY_MEMORY_KIB = 8 * 1024
_TIME_COST = 3
_MEMORY_KIB = 64 * 1024
_PARALLELISM = 4


@dataclass(frozen=True, slots=True)
class PasswordHash:
    """Stored password verifier. Keep this out of logs and ordinary responses."""

    encoded: str = field(repr=False)


class PasswordVerification(StrEnum):
    INVALID = "invalid"
    VALID = "valid"
    VALID_REHASH_REQUIRED = "valid_rehash_required"


class PasswordCredentials:
    """CPU-bound password operations. Callers must bound concurrency."""

    def __init__(self) -> None:
        self._hasher = PasswordHasher(
            time_cost=_TIME_COST,
            memory_cost=_MEMORY_KIB,
            parallelism=_PARALLELISM,
            type=Type.ID,
        )

    def hash(self, password: str) -> PasswordHash:
        encoded = _password_bytes(password)
        if encoded is None:
            raise ValueError("Password is empty or exceeds the supported input limit")
        return PasswordHash(self._hasher.hash(encoded))

    def verify(self, password: str, stored: PasswordHash) -> PasswordVerification:
        encoded = _password_bytes(password)
        if encoded is None or not _supported_hash(stored.encoded):
            return PasswordVerification.INVALID
        try:
            if not self._hasher.verify(stored.encoded, encoded):
                return PasswordVerification.INVALID
        except (InvalidHashError, VerificationError):
            return PasswordVerification.INVALID
        if self._hasher.check_needs_rehash(stored.encoded):
            return PasswordVerification.VALID_REHASH_REQUIRED
        return PasswordVerification.VALID


def _password_bytes(password: str) -> bytes | None:
    if not password or len(password) > _MAX_PASSWORD_BYTES:
        return None
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return encoded if len(encoded) <= _MAX_PASSWORD_BYTES else None


def _supported_hash(encoded: str) -> bool:
    if not encoded.isascii() or not 1 <= len(encoded) <= _MAX_HASH_LENGTH:
        return False
    try:
        parameters = extract_parameters(encoded)
    except (InvalidHashError, ValueError):
        return False
    # Inspect the claimed costs before the Argon2 library allocates resources.
    return (
        parameters.type is Type.ID
        and parameters.version == ARGON2_VERSION
        and _MIN_VERIFY_MEMORY_KIB <= parameters.memory_cost <= _MEMORY_KIB
        and 1 <= parameters.time_cost <= _TIME_COST
        and 1 <= parameters.parallelism <= _PARALLELISM
        and 8 <= parameters.salt_len <= 64
        and 16 <= parameters.hash_len <= 64
    )
