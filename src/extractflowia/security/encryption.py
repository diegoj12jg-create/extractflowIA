"""Authenticated encryption for credential values using externally supplied keys."""

from dataclasses import dataclass, field
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .credentials import CredentialReference
from .secrets import SecretUnavailable, SecretValue

_FORMAT_VERSION = 1
_NONCE_SIZE = 12
_KEY_SIZE = 32
_TAG_SIZE = 16


@dataclass(frozen=True, slots=True)
class CredentialEncryptionKey:
    version: int
    material: SecretValue = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version < 1:
            raise ValueError("Encryption key version must be a positive integer")
        if len(self.material.reveal()) != _KEY_SIZE:
            raise ValueError("Credential encryption requires a 32-byte key")


@dataclass(frozen=True, slots=True)
class EncryptedSecret:
    """Ciphertext and metadata for storage separate from the encryption key."""

    format_version: int
    key_version: int
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.format_version) is not int or self.format_version < 1:
            raise ValueError("Invalid encrypted secret format version")
        if type(self.key_version) is not int or self.key_version < 1:
            raise ValueError("Invalid encrypted secret key version")
        if type(self.nonce) is not bytes or len(self.nonce) != _NONCE_SIZE:
            raise ValueError("Invalid encrypted secret nonce")
        if type(self.ciphertext) is not bytes or len(self.ciphertext) <= _TAG_SIZE:
            raise ValueError("Invalid encrypted secret ciphertext")


def encrypt_secret(
    reference: CredentialReference, secret: SecretValue, key: CredentialEncryptionKey
) -> EncryptedSecret:
    nonce = urandom(_NONCE_SIZE)
    ciphertext = AESGCM(key.material.reveal()).encrypt(
        nonce, secret.reveal(), _associated_data(reference, key.version)
    )
    return EncryptedSecret(_FORMAT_VERSION, key.version, nonce, ciphertext)


def decrypt_secret(
    reference: CredentialReference,
    encrypted: EncryptedSecret,
    key: CredentialEncryptionKey,
) -> SecretValue:
    if (
        encrypted.format_version != _FORMAT_VERSION
        or encrypted.key_version != key.version
    ):
        raise SecretUnavailable("Encrypted credential unavailable")
    try:
        plaintext = AESGCM(key.material.reveal()).decrypt(
            encrypted.nonce,
            encrypted.ciphertext,
            _associated_data(reference, key.version),
        )
    except InvalidTag:
        pass
    else:
        return SecretValue(plaintext)
    raise SecretUnavailable("Encrypted credential unavailable")


def _associated_data(reference: CredentialReference, key_version: int) -> bytes:
    return (
        f"extractflowia:credential:{_FORMAT_VERSION}:{reference.id}:"
        f"{reference.version}:{key_version}"
    ).encode("ascii")
