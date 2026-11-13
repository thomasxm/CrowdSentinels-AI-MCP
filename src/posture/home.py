"""Where posture keeps its own state: separate from the IR investigation state (plan §3)."""

from __future__ import annotations

import errno
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ENV_HOME = "CROWDSENTINEL_POSTURE_HOME"
PRIVATE_DIR_MODE = 0o700


@dataclass(frozen=True)
class PostureHome:
    root: Path

    @property
    def config_dir(self) -> Path:
        return self.root / "config"

    @property
    def state_dir(self) -> Path:
        return self.root / "state"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def posture_file(self) -> Path:
        return self.config_dir / "posture.yaml"

    @property
    def scope_file(self) -> Path:
        return self.config_dir / "scope.yaml"

    @property
    def ledger_file(self) -> Path:
        return self.state_dir / "ledger.jsonl"

    @property
    def findings_db(self) -> Path:
        return self.state_dir / "findings.db"

    @property
    def runs_dir(self) -> Path:
        return self.root / "runs"

    @property
    def tool_store_dir(self) -> Path:
        return self.root / "tool-store"

    @property
    def known_hosts(self) -> Path:
        """Posture-managed SSH known hosts (host keys or `@cert-authority` lines). The operator's own
        ~/.ssh/known_hosts is never trusted; the system-wide /etc/ssh/ssh_known_hosts still applies."""
        return self.root / "ssh" / "known_hosts"

    @property
    def ansible_config(self) -> Path:
        """Posture-managed ansible.cfg (rendered by the setup engine, plan §17.6 step 7)."""
        return self.root / "ansible" / "ansible.cfg"


def resolve_home(env: Mapping[str, str] | None = None) -> PostureHome:
    """`$CROWDSENTINEL_POSTURE_HOME`, else `~/.crowdsentinel/posture`."""
    source = os.environ if env is None else env
    raw = source.get(ENV_HOME, "").strip()
    root = Path(raw).expanduser() if raw else Path.home() / ".crowdsentinel" / "posture"
    return PostureHome(root=root.absolute())


def ensure_private_dir(path: Path) -> Path:
    """Create `path` and any missing parents as 0700. Existing directories are left as they are."""
    missing = [p for p in (path, *path.parents) if not p.exists()]
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=PRIVATE_DIR_MODE)
        except FileExistsError:
            continue
    if not path.is_dir():  # e.g. a dangling symlink, which exists() reports as missing
        raise NotADirectoryError(errno.ENOTDIR, "not a directory (a dangling symlink?)", str(path))
    return path
