"""Write the PowerShell each posture playbook runs (ansible.windows.win_powershell `script:`) to
<out>/<playbook>-<n>.ps1, so PSScriptAnalyzer can lint it in CI (.github/workflows/ci.yml).

Usage: python scripts/ci/extract_posture_powershell.py <out-dir>
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

PLAYBOOKS = Path(__file__).resolve().parents[2] / "src" / "posture" / "ansible" / "playbooks"
MODULES = ("ansible.windows.win_powershell", "win_powershell")


def _tasks(node: object) -> list[dict]:
    """Every task in a play or task list, blocks included."""
    found: list[dict] = []
    if isinstance(node, list):
        for item in node:
            found += _tasks(item)
    elif isinstance(node, dict):
        if any(m in node for m in MODULES):
            found.append(node)
        for key in ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            found += _tasks(node.get(key))
    return found


def main(out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    for playbook in sorted(PLAYBOOKS.glob("*.yml")):
        for n, task in enumerate(_tasks(yaml.safe_load(playbook.read_text())), 1):
            body = next(task[m] for m in MODULES if m in task)
            script = body.get("script") if isinstance(body, dict) else None
            if isinstance(script, str):
                (out / f"{playbook.stem}-{n}.ps1").write_text(script)
                written += 1
    print(f"{written} PowerShell scripts from {PLAYBOOKS}")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
