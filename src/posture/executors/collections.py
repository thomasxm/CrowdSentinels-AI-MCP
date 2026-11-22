"""Installed Ansible collections, as `ansible-galaxy collection list` reports them."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from src.posture.tooling import ansible_tool, path_with_posture_first

WINDOWS_COLLECTION = "ansible.windows"


def _galaxy() -> str | None:
    return ansible_tool("ansible-galaxy")


def installed_collections(
    *, timeout_seconds: int = 60, ansible_config: Path | None = None, overrides: dict[str, str] | None = None
) -> frozenset[str]:
    """Collection names visible to Ansible; empty if they cannot be listed (callers fail closed)."""
    binary = _galaxy()
    if binary is None:
        return frozenset()
    env_override = {"ANSIBLE_CONFIG": str(ansible_config)} if ansible_config else {}
    try:
        # A read-only probe: Ansible's scratch and Galaxy cache go to a throwaway directory instead
        # of creating ~/.ansible (doctor and `setup --check` must change nothing).
        with tempfile.TemporaryDirectory(prefix="posture-galaxy-") as scratch:
            scratch_env = {
                "ANSIBLE_LOCAL_TEMP": str(Path(scratch, "tmp")),
                "ANSIBLE_GALAXY_CACHE_DIR": str(Path(scratch, "cache")),
            }
            if not (Path.home() / ".ansible").exists():
                # Ansible creates its home on startup. With none yet, it holds no collections, so
                # pointing it at the scratch directory changes nothing that the listing could find.
                scratch_env["ANSIBLE_HOME"] = scratch
            completed = subprocess.run(
                [binary, "collection", "list", "--format", "json"],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
                env={
                    **os.environ,
                    **env_override,
                    **(overrides or {}),
                    **scratch_env,
                    "PATH": path_with_posture_first(),
                },
            )
        listing = json.loads(completed.stdout) if completed.returncode == 0 else {}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return frozenset()
    if not isinstance(listing, dict):
        return frozenset()
    return frozenset(name for path in listing.values() if isinstance(path, dict) for name in path)
