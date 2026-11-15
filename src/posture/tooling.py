"""Locate the Ansible command-line tools that belong to posture's own environment.

Posture pins ansible-core in its extra. The tools installed next to this interpreter (the posture
venv, a pipx venv, or the system-mode venv) are the ones that match it, and they can see
posture's Python dependencies (pypsrp, ...). Whatever `ansible-playbook` happens to come first on
PATH may be a different ansible-core without them, which would make inventory and runs disagree.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def bin_dir() -> Path:
    return Path(sys.executable).parent


def ansible_tool(name: str) -> str | None:
    """`name` (e.g. "ansible-playbook") from posture's environment first, then PATH."""
    beside_python = bin_dir() / name
    return str(beside_python) if beside_python.is_file() else shutil.which(name)


def path_with_posture_first(current: str | None = None) -> str:
    """PATH for Ansible subprocesses, with posture's bin directory first."""
    existing = os.environ.get("PATH", "") if current is None else current
    return os.pathsep.join([str(bin_dir()), *(part for part in existing.split(os.pathsep) if part)])
