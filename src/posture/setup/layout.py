"""Where a system-mode install lives (plan §17.1, §17.7).

- `/opt/crowdsentinel/posture`: root-owned, hash-pinned venv, its Python, and the two libexec
  entry points that run posture as the service account.
- `/var/lib/crowdsentinel/posture`: the posture home, owned by the `crowdsentinel` service account.
- `/usr/local/bin/crowdsentinel-posture[-mcp-server]`: what operators run. Each is a fixed
  `sudo -n -u crowdsentinel <libexec entry point>`, allowed by a sudoers drop-in only for members of
  the `crowdsentinel-posture` group, and limited to read and check commands (setup/scripts.py).
  Operators never read posture data directly, and the ledger records who acted (SUDO_USER).
- `/usr/local/sbin/crowdsentinel-posture-admin`: the full CLI for root (setup, scope import, ...).

There is no network listener: the posture MCP server has no authentication yet, so system mode
serves MCP over stdio through the wrapper. Paths are a dataclass so tests can relocate them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

MANAGED_HEADER = "Managed by crowdsentinel posture setup"


@dataclass(frozen=True)
class SystemLayout:
    prefix: Path = Path("/opt/crowdsentinel/posture")
    var_dir: Path = Path("/var/lib/crowdsentinel")
    bin_dir: Path = Path("/usr/local/bin")
    sbin_dir: Path = Path("/usr/local/sbin")
    sudoers_dir: Path = Path("/etc/sudoers.d")
    log_dir: Path = Path("/var/log/crowdsentinel")
    systemd_dir: Path = Path("/etc/systemd/system")
    subuid_file: Path = Path("/etc/subuid")
    subgid_file: Path = Path("/etc/subgid")
    account: str = "crowdsentinel"
    operators_group: str = "crowdsentinel-posture"
    root_uid: int = field(default=0)  # owner of everything under prefix; tests run as themselves

    @property
    def home(self) -> Path:
        return self.var_dir / "posture"

    @property
    def venv(self) -> Path:
        return self.prefix / "venv"

    @property
    def python_dir(self) -> Path:
        return self.prefix / "python"

    @property
    def libexec(self) -> Path:
        return self.prefix / "libexec"

    @property
    def cli_entry(self) -> Path:
        return self.libexec / "posture-cli"

    @property
    def mcp_entry(self) -> Path:
        return self.libexec / "posture-mcp"

    @property
    def admin_entry(self) -> Path:
        return self.libexec / "posture-admin"

    @property
    def http_entry(self) -> Path:
        return self.libexec / "posture-http"

    @property
    def jobs_entry(self) -> Path:
        return self.libexec / "posture-jobs"

    @property
    def system_unit(self) -> Path:
        return self.systemd_dir / "crowdsentinel-posture.service"

    @property
    def admin_wrapper(self) -> Path:
        return self.sbin_dir / "crowdsentinel-posture-admin"

    @property
    def cli_wrapper(self) -> Path:
        return self.bin_dir / "crowdsentinel-posture"

    @property
    def mcp_wrapper(self) -> Path:
        return self.bin_dir / "crowdsentinel-posture-mcp-server"

    @property
    def sudoers(self) -> Path:
        return self.sudoers_dir / "crowdsentinel-posture"

    @property
    def lock(self) -> Path:
        return self.prefix / "setup.lock"
