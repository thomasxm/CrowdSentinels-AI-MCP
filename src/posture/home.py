"""Where posture keeps its own state: separate from the IR investigation state."""

from __future__ import annotations

import errno
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ENV_HOME = "CROWDSENTINEL_POSTURE_HOME"
# Several teams on one controller (plan §14): each team's home is <posture home>/tenants/<name>,
# with its own scope, inventory, keys, approvals, ledger, findings and webhooks.
ENV_TENANT = "CROWDSENTINEL_POSTURE_TENANT"
TENANTS_DIR = "tenants"
DEFAULT_TENANT = "default"
TENANT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
PRIVATE_DIR_MODE = 0o700


@dataclass(frozen=True)
class PostureHome:
    root: Path

    @property
    def tenant(self) -> str | None:
        """The team this home belongs to when it is a tenant home (<base>/tenants/<name>)."""
        name = self.root.name
        return name if self.root.parent.name == TENANTS_DIR and TENANT_NAME.fullmatch(name) else None

    def named(self, base: str) -> str:
        """`base` for the default home, `base-<tenant>` for a tenant's (systemd units, MCP entries)."""
        return f"{base}-{self.tenant}" if self.tenant else base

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
        """Posture-managed ansible.cfg (rendered by the setup engine)."""
        return self.root / "ansible" / "ansible.cfg"


def resolve_home(env: Mapping[str, str] | None = None) -> PostureHome:
    """`$CROWDSENTINEL_POSTURE_HOME`, else `~/.crowdsentinel/posture`; with
    `$CROWDSENTINEL_POSTURE_TENANT` (or `posture --tenant`), that team's home under `tenants/`."""
    from src.posture.errors import ConfigError

    source = os.environ if env is None else env
    raw = source.get(ENV_HOME, "").strip()
    root = (Path(raw).expanduser() if raw else Path.home() / ".crowdsentinel" / "posture").absolute()
    tenant = source.get(ENV_TENANT, "").strip()
    if not tenant or tenant == DEFAULT_TENANT:
        return PostureHome(root=root)
    if not TENANT_NAME.fullmatch(tenant):
        raise ConfigError(f"tenant {tenant[:64]!r}: lowercase letters, digits, - and _ (at most 63)")
    if PostureHome(root).tenant is not None:  # the home is a tenant home already (a unit or MCP entry)
        if PostureHome(root).tenant != tenant:
            raise ConfigError(f"{ENV_HOME} is tenant {PostureHome(root).tenant}'s home, not {tenant}'s")
        return PostureHome(root=root)
    return PostureHome(root=root / TENANTS_DIR / tenant)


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
