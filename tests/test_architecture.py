"""AST architectural boundary tests enforcing strict Clean Architecture."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "docdisarm"


def _imports_in(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_domain_has_zero_outer_layer_imports() -> None:
    forbidden = ("docdisarm.application", "docdisarm.infrastructure", "docdisarm.interfaces", "fitz", "pymupdf", "PIL")
    for py_file in (SRC_ROOT / "domain").rglob("*.py"):
        imports = _imports_in(py_file)
        violations = [imp for imp in imports if imp.startswith(forbidden)]
        assert not violations, f"Domain file {py_file.name} imported outer layer: {violations}"


def test_application_has_zero_infrastructure_or_interface_imports() -> None:
    forbidden = ("docdisarm.infrastructure", "docdisarm.interfaces", "fitz", "pymupdf", "PIL")
    for py_file in (SRC_ROOT / "application").rglob("*.py"):
        imports = _imports_in(py_file)
        violations = [imp for imp in imports if imp.startswith(forbidden)]
        assert not violations, f"Application file {py_file.name} imported outer layer: {violations}"
