"""Installed Ansible collections, as `ansible-galaxy collection list` reports them."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from src.posture.tooling import ansible_tool, path_with_posture_first

WINDOWS_COLLECTION = "ansible.windows"


def _galaxy() -> str | None:
    return ansible_tool("ansible-galaxy")


def installed_collections(*, timeout_seconds: int = 60, ansible_config: Path | None = None) -> frozenset[str]:
    """Collection names visible to Ansible; empty if they cannot be listed (callers fail closed)."""
    binary = _galaxy()
    if binary is None:
        return frozenset()
    env_override = {"ANSIBLE_CONFIG": str(ansible_config)} if ansible_config else {}
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [binary, "collection", "list", "--format", "json"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            env={**os.environ, **env_override, "PATH": path_with_posture_first()},
        )
        listing = json.loads(completed.stdout) if completed.returncode == 0 else {}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return frozenset()
    if not isinstance(listing, dict):
        return frozenset()
    return frozenset(name for path in listing.values() if isinstance(path, dict) for name in path)
