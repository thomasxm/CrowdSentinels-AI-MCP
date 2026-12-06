"""Separation guards.

1. Posture code imports only posture modules, the allowed shared modules, stdlib and third-party.
2. IR code never imports posture, except the single CLI mount point.
3. The posture CLI module is stdlib-only at import time, so the IR CLI works without the extra.
4. No private or range addresses in posture code or tests: only loopback, unspecified and
   RFC 5737 documentation ranges.
"""

from __future__ import annotations

import ast
import ipaddress
import re
import sys
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
POSTURE = SRC / "posture"
ALLOWED_SHARED = (
    "src.transport_security",
    "src.transport_audit",
    "src.logging_config",
    "src.toolcalls",
    "src.version",
    "src.shared",
    "src.clients.common",
)
IR_MOUNT_POINTS = {("src/cli/main.py", "src.posture.cli")}
DOC_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")
)
IPV4_LITERAL = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(ROOT).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


class _Imports(ast.NodeVisitor):
    """Collect (module, lineno, at_module_level) for every import in a file."""

    def __init__(self, path: Path) -> None:
        name = _module_name(path)
        self.package = name.split(".") if path.name == "__init__.py" else name.split(".")[:-1]
        self.depth = 0
        self.found: list[tuple[str, int, bool]] = []

    def _nested(self, node: ast.AST) -> None:
        self.depth += 1
        self.generic_visit(node)
        self.depth -= 1

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _nested

    def visit_Import(self, node: ast.Import) -> None:
        self.found.extend((alias.name, node.lineno, self.depth == 0) for alias in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            base = self.package[: len(self.package) - (node.level - 1)]
            module = ".".join(base + ([node.module] if node.module else []))
        else:
            module = node.module or ""
        self.found.append((module, node.lineno, self.depth == 0))


def _imports(path: Path) -> list[tuple[str, int, bool]]:
    collector = _Imports(path)
    collector.visit(ast.parse(path.read_text(), filename=str(path)))
    return collector.found


def _python_files(root: Path) -> Iterator[Path]:
    return (p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def test_posture_imports_only_posture_or_shared_modules():
    violations = [
        f"{path.relative_to(ROOT)}:{line} imports {module}"
        for path in _python_files(POSTURE)
        for module, line, _ in _imports(path)
        if module.startswith("src.") and not module.startswith("src.posture") and not module.startswith(ALLOWED_SHARED)
    ]
    assert not violations, "posture must not import IR modules:\n" + "\n".join(violations)


def test_ir_code_does_not_import_posture():
    violations = []
    for path in _python_files(SRC):
        if POSTURE in path.parents:
            continue
        rel = path.relative_to(ROOT).as_posix()
        for module, line, _ in _imports(path):
            if module.startswith("src.posture") and (rel, module) not in IR_MOUNT_POINTS:
                violations.append(f"{rel}:{line} imports {module}")
    assert not violations, "IR code must not import posture:\n" + "\n".join(violations)


def test_posture_cli_is_stdlib_only_at_import_time():
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    offenders = [
        f"line {line}: {module}"
        for module, line, top_level in _imports(POSTURE / "cli.py")
        if top_level and module.split(".")[0] not in allowed
    ]
    assert not offenders, "src/posture/cli.py must import only stdlib at module level:\n" + "\n".join(offenders)


def test_no_private_or_range_addresses_in_posture_code_and_tests():
    offenders = []
    for path in [*_python_files(POSTURE), *_python_files(ROOT / "tests" / "posture")]:
        text = path.read_text()
        for match in IPV4_LITERAL.finditer(text):
            try:
                address = ipaddress.ip_address(match.group())
            except ValueError:
                continue
            if address.is_unspecified or any(address in net for net in DOC_NETWORKS):
                continue
            offenders.append(f"{path.relative_to(ROOT)}: {match.group()}")
        if "crowdsentinel-range" in text and path != Path(__file__):
            offenders.append(f"{path.relative_to(ROOT)}: mentions crowdsentinel-range")
    assert not offenders, "only loopback / RFC 5737 addresses are allowed:\n" + "\n".join(offenders)
