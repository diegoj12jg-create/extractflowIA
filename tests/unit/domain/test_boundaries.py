import ast
import sys
from pathlib import Path

import extractflowia.domain


def test_domain_only_imports_the_standard_library_and_its_own_modules() -> None:
    module_file = extractflowia.domain.__file__
    assert module_file is not None
    for path in Path(module_file).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                assert node.level <= 1, (
                    f"{path.name} leaves the domain through a relative import"
                )
                modules = [node.module] if node.level == 0 and node.module else []
            else:
                continue
            for module in modules:
                assert (
                    module.split(".")[0] in sys.stdlib_module_names
                    or module == "extractflowia.domain"
                    or module.startswith("extractflowia.domain.")
                ), f"{path.name} imports {module} outside the domain"
