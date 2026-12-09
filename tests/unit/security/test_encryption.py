from dataclasses import replace
from uuid import uuid4

import pytest

from extractflowia.security.credentials import CredentialId, CredentialReference
from extractflowia.security.encryption import (
    CredentialEncryptionKey,
    decrypt_secret,
    encrypt_secret,
)
from extractflowia.security.secrets import SecretUnavailable, SecretValue

REFERENCE = CredentialReference(CredentialId(uuid4()), 3)
KEY = CredentialEncryptionKey(2, SecretValue(bytes(range(32))))
VALUE = SecretValue(b"fictional fixture\x00\xff")


def test_ciphertext_round_trips_exact_bytes_with_a_fresh_nonce() -> None:
    first = encrypt_secret(REFERENCE, VALUE, KEY)
    second = encrypt_secret(REFERENCE, VALUE, KEY)

    assert first.nonce != second.nonce
    assert first.key_version == KEY.version
    assert decrypt_secret(REFERENCE, first, KEY).reveal() == VALUE.reveal()
    assert decrypt_secret(REFERENCE, second, KEY).reveal() == VALUE.reveal()
    assert "fictional fixture" not in repr(first)
    assert "material" not in repr(KEY)


@pytest.mark.parametrize(
    "reference",
    [
        replace(REFERENCE, id=CredentialId(uuid4())),
        replace(REFERENCE, version=REFERENCE.version + 1),
    ],
)
def test_ciphertext_cannot_be_transplanted_to_a_different_credential_version(
    reference: CredentialReference,
) -> None:
    encrypted = encrypt_secret(REFERENCE, VALUE, KEY)
    with pytest.raises(SecretUnavailable):
        decrypt_secret(reference, encrypted, KEY)


@pytest.mark.parametrize(
    "key",
    [
        CredentialEncryptionKey(KEY.version, SecretValue(bytes(reversed(range(32))))),
        replace(KEY, version=KEY.version + 1),
    ],
)
def test_wrong_key_material_or_version_is_rejected(
    key: CredentialEncryptionKey,
) -> None:
    encrypted = encrypt_secret(REFERENCE, VALUE, KEY)
    with pytest.raises(SecretUnavailable) as failure:
        decrypt_secret(REFERENCE, encrypted, key)
    assert failure.value.__context__ is None


def test_ciphertext_and_nonce_tampering_are_rejected() -> None:
    encrypted = encrypt_secret(REFERENCE, VALUE, KEY)
    altered = replace(
        encrypted,
        ciphertext=bytes([encrypted.ciphertext[0] ^ 1]) + encrypted.ciphertext[1:],
    )
    with pytest.raises(SecretUnavailable):
        decrypt_secret(REFERENCE, altered, KEY)
    altered = replace(
        encrypted, nonce=bytes([encrypted.nonce[0] ^ 1]) + encrypted.nonce[1:]
    )
    with pytest.raises(SecretUnavailable):
        decrypt_secret(REFERENCE, altered, KEY)


def test_unknown_envelope_format_is_rejected() -> None:
    encrypted = encrypt_secret(REFERENCE, VALUE, KEY)
    with pytest.raises(SecretUnavailable):
        decrypt_secret(REFERENCE, replace(encrypted, format_version=2), KEY)


def test_key_must_be_exactly_256_bits() -> None:
    with pytest.raises(ValueError, match="32-byte"):
        CredentialEncryptionKey(1, SecretValue(bytes(16)))
