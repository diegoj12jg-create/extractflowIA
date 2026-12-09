"""Read-only delivery of explicitly bound environment credentials."""

import re
from collections.abc import Callable, Mapping
from os import getenv

from extractflowia.security.credentials import SecretLocator
from extractflowia.security.secrets import SecretUnavailable, SecretValue

ENVIRONMENT_PROVIDER = "environment"
_VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class EnvironmentSecretProvider:
    """Resolve exact secret versions from trusted deployment bindings."""

    def __init__(
        self,
        bindings: Mapping[tuple[str, int], str],
        read_variable: Callable[[str], str | None] = getenv,
    ) -> None:
        names: set[str] = set()
        self._bindings = dict(bindings)
        for (key, version), name in self._bindings.items():
            if not key.strip() or type(version) is not int or version < 1:
                raise ValueError(
                    "Environment secret bindings require a key and a positive version"
                )
            if not _VARIABLE_NAME.fullmatch(name):
                raise ValueError("Invalid environment secret variable name")
            if name in names:
                raise ValueError(
                    "A secret variable must be bound to a single key and version"
                )
            names.add(name)
        self._read_variable = read_variable

    async def resolve(self, locator: SecretLocator, version: int) -> SecretValue:
        if locator.provider != ENVIRONMENT_PROVIDER or type(version) is not int:
            raise SecretUnavailable("Environment credential unavailable")
        name = self._bindings.get((locator.key, version))
        if name is None:
            raise SecretUnavailable("Environment credential unavailable")

        try:
            value = self._read_variable(name)
            if isinstance(value, str) and value:
                return SecretValue(value.encode("utf-8"))
        except Exception:
            # The environment source may return diagnostics containing sensitive values.
            pass
        raise SecretUnavailable("Environment credential unavailable")
