#!/usr/bin/env python3
"""Policy-as-code: every new function in src/ must be referenced by a test.

Strategy mapping: "A CI stage can be made for checking that a test
accompanies every new function."

How it works (AST + diff, no heuristics on the test side):
1. `git diff <base>...HEAD` for src/**/*.py yields the added-line numbers.
2. Each changed file is parsed with `ast`; a function is NEW when its `def`
   line is one of the added lines.
3. A new function passes when its name appears (word-boundary match) in any
   file under tests/.

Scope rules (deliberate, documented):
- Private helpers (leading underscore) and dunders are exempt — they are
  covered through the public functions that use them.
- Nested (closure) functions are exempt — implementation details.
- `@overload` stubs are exempt.
- A def line (or the line above it) containing `no-test-required:` plus a
  reason is exempt — the escape hatch is visible in review.

Usage:
    python scripts/ci/check_test_accompaniment.py --base origin/main
"""

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path

SRC_DIR = "src"
TESTS_DIR = "tests"
PRAGMA = "no-test-required:"
EXEMPT_DECORATORS = {"overload"}


def run_git(args: list[str], cwd: Path) -> str:
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def added_lines_by_file(base: str, repo_root: Path) -> dict[str, set[int]]:
    """Map changed src python files -> set of added line numbers (new coords)."""
    diff = run_git(["diff", "--unified=0", f"{base}...HEAD", "--", f"{SRC_DIR}/"], repo_root)
    files: dict[str, set[int]] = {}
    current: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path = line[len("+++ b/") :]
            current = path if path.endswith(".py") else None
        elif line.startswith("@@") and current:
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                files.setdefault(current, set()).update(range(start, start + count))
    return {f: lines for f, lines in files.items() if lines}


def _decorator_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names = set()
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute):
            names.add(target.attr)
        elif isinstance(target, ast.Name):
            names.add(target.id)
    return names


def new_functions_in_file(path: Path, added: set[int]) -> list[tuple[str, int]]:
    """Return (name, line) for top-level/class-level functions added by the diff."""
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise SystemExit(f"Cannot parse {path}: {exc}")

    candidates: list[tuple[str, int]] = []
    scopes: list[ast.AST] = [tree]
    while scopes:
        scope = scopes.pop()
        for node in ast.iter_child_nodes(scope):
            if isinstance(node, ast.ClassDef):
                scopes.append(node)  # methods count; their nested closures do not
                continue
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.lineno not in added:
                continue
            if node.name.startswith("_"):
                continue
            if _decorator_names(node) & EXEMPT_DECORATORS:
                continue
            context = "\n".join(lines[max(0, node.lineno - 2) : node.lineno])
            if PRAGMA in context:
                continue
            candidates.append((node.name, node.lineno))
    return candidates


def load_test_corpus(repo_root: Path) -> str:
    corpus = []
    for test_file in sorted((repo_root / TESTS_DIR).rglob("*.py")):
        corpus.append(test_file.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(corpus)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="origin/main", help="Base ref to diff against (default: origin/main)")
    parser.add_argument("--repo-root", default=".", help="Repository root")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    changed = added_lines_by_file(args.base, repo_root)
    if not changed:
        print(f"No src/ python changes vs {args.base}; nothing to check.")
        return 0

    corpus = load_test_corpus(repo_root)
    missing: list[str] = []
    checked = 0
    for rel_path, added in sorted(changed.items()):
        full = repo_root / rel_path
        if not full.exists():  # deleted files have no new functions
            continue
        for name, line in new_functions_in_file(full, added):
            checked += 1
            if re.search(rf"\b{re.escape(name)}\b", corpus):
                continue
            missing.append(f"  {rel_path}:{line}  {name}()")

    if missing:
        print(f"POLICY FAILURE: {len(missing)} new function(s) have no accompanying test:\n")
        print("\n".join(missing))
        print(
            "\nEvery new public function needs a test (see tests/README.md)."
            f"\nGenuinely untestable? Annotate the def line: `# {PRAGMA} <reason>`."
        )
        return 1

    print(f"OK: {checked} new function(s) vs {args.base}, all referenced by tests.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
