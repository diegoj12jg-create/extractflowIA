"""Read bounded declarative plugin candidates from trusted local locations."""

import asyncio
import os
import stat
from pathlib import Path

from extractflowia.application.plugin_discovery import PluginDiscoveryUnavailable
from extractflowia.domain.plugins import PluginManifest

from .plugin_manifest_input import InvalidPluginManifest, read_plugin_manifest
from .variable_definition_input import DefinitionInputFormat

_FORMATS = {
    ".json": DefinitionInputFormat.JSON,
    ".yaml": DefinitionInputFormat.YAML,
    ".yml": DefinitionInputFormat.YAML,
}


class LocalPluginDirectories:
    def __init__(
        self, directories: tuple[Path, ...], *, max_entries: int = 256
    ) -> None:
        if any(not path.is_absolute() for path in directories):
            raise ValueError("Plugin directories must be absolute")
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("The plugin discovery entry limit must be positive")
        if len(directories) > max_entries or len(set(directories)) != len(directories):
            raise ValueError(
                "Configure distinct plugin directories within the entry limit"
            )
        self._directories = directories
        self._max_entries = max_entries

    async def scan(self) -> tuple[PluginManifest | None, ...]:
        return await asyncio.to_thread(self._scan)

    def _scan(self) -> tuple[PluginManifest | None, ...]:
        entries = 0
        candidates: list[PluginManifest | None] = []
        try:
            for directory in self._directories:
                descriptor = os.open(
                    directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                try:
                    names: list[str] = []
                    with os.scandir(descriptor) as files:
                        for entry in files:
                            entries += 1
                            if entries > self._max_entries:
                                raise PluginDiscoveryUnavailable(
                                    "Plugin discovery entry limit exceeded"
                                )
                            if Path(entry.name).suffix.lower() in _FORMATS:
                                names.append(entry.name)
                    candidates.extend(
                        _read_candidate(descriptor, name) for name in sorted(names)
                    )
                finally:
                    os.close(descriptor)
        except (OSError, NotImplementedError):
            raise PluginDiscoveryUnavailable(
                "Plugin directories could not be scanned"
            ) from None
        return tuple(candidates)


def _read_candidate(directory: int, name: str) -> PluginManifest | None:
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                return None
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                return read_plugin_manifest(
                    stream, input_format=_FORMATS[Path(name).suffix.lower()]
                )
        finally:
            os.close(descriptor)
    except (OSError, InvalidPluginManifest):
        return None
