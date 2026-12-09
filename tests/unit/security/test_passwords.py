from typing import NoReturn

import pytest
from argon2 import PasswordHasher, Type

from extractflowia.security.passwords import (
    PasswordCredentials,
    PasswordHash,
    PasswordVerification,
)

PASSWORD = "  fictional contraseña  "


def test_password_hash_is_salted_and_verifies_exact_input() -> None:
    credentials = PasswordCredentials()
    first = credentials.hash(PASSWORD)
    second = credentials.hash(PASSWORD)

    assert first.encoded.startswith("$argon2id$")
    assert first != second
    assert first.encoded not in repr(first)
    assert PASSWORD not in first.encoded
    assert credentials.verify(PASSWORD, first) is PasswordVerification.VALID
    assert credentials.verify(PASSWORD.strip(), first) is PasswordVerification.INVALID


def test_supported_older_cost_returns_a_rehash_signal_only_after_verification() -> None:
    old = PasswordHash(
        PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1, type=Type.ID).hash(
            PASSWORD
        )
    )
    credentials = PasswordCredentials()
    assert (
        credentials.verify(PASSWORD, old) is PasswordVerification.VALID_REHASH_REQUIRED
    )
    assert credentials.verify("incorrect fixture", old) is PasswordVerification.INVALID


@pytest.mark.parametrize("password", ["", "x" * 1025, "á" * 513, "\udcff"])
def test_disallowed_password_input_is_rejected_before_hashing(password: str) -> None:
    credentials = PasswordCredentials()
    with pytest.raises(ValueError, match="input limit"):
        credentials.hash(password)
    assert (
        credentials.verify(password, PasswordHash("unused"))
        is PasswordVerification.INVALID
    )


@pytest.mark.parametrize(
    "encoded",
    [
        "malformed-verifier",
        "$argon2id$v=19$m=1073741824,t=1,p=1$c2FsdGZpeHR1cmU$aGFzaGZpeHR1cmU",
        "$argon2id$v=19$m=65536,t=999,p=4$c2FsdGZpeHR1cmU$aGFzaGZpeHR1cmU",
        "$argon2i$v=19$m=65536,t=3,p=4$c2FsdGZpeHR1cmU$aGFzaGZpeHR1cmU",
        "$argon2id$v=16$m=65536,t=3,p=4$c2FsdGZpeHR1cmU$aGFzaGZpeHR1cmU",
    ],
)
def test_invalid_algorithm_format_or_cost_never_runs_argon2_verification(
    encoded: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(*args: object, **kwargs: object) -> NoReturn:
        pytest.fail("Untrusted verifier reached Argon2")

    monkeypatch.setattr(PasswordHasher, "verify", unexpected)
    assert (
        PasswordCredentials().verify(PASSWORD, PasswordHash(encoded))
        is PasswordVerification.INVALID
    )
