from importlib.metadata import metadata
from pathlib import Path

import extractflowia


def test_package_is_importable_with_matching_distribution_metadata() -> None:
    assert Path(extractflowia.__file__).name == "__init__.py"
    assert metadata("extractflowia")["Name"] == extractflowia.__name__
