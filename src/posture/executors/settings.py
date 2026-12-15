"""Settings posture enforces on every Ansible run: whatever the inventory says, target
identity is verified and nothing is forwarded to targets.

Extra vars have the highest precedence in Ansible, so inventory variables cannot override these.
- `ansible_host_key_checking` is forced on.
- `ansible_ssh_args` is replaced by posture's options. In the ssh command line they come first, and
  ssh keeps the first value of each option.
- Inventory-supplied `ansible_ssh_common_args` / `_extra_args` (and the scp/sftp variants) are
  blanked, so `HostKeyAlias`, `ProxyCommand`, `-F`, `-A` and similar cannot be injected. The
  operator's own ~/.ssh/config still applies, e.g. for bastions.
- The ssh binary is pinned.
- Connection multiplexing is off (`ControlPath=none`): an existing master socket from some other,
  less strict, ssh session is never reused. With `executor.ansible_runner.ssh_connection_reuse`
  (off by default) a run's connections to a host share one master, through a socket in a
  directory posture creates for that run alone (0700, in /run/user/<uid> or /tmp, never a path
  from the environment; closed and removed after the run, runner.py). Nothing else's socket is
  ever used, and runs through jump hosts never reuse (%C names a socket by user, address and port
  only, and two routes can lead to the same address). The cost: while the run lasts, another
  process of the same user could use that master, or put its own in its place and so read or
  forge what posture sees on that host. It needs no key for that.
- Pipelining is on (`executor.ansible_runner.pipelining`, default true): Ansible sends each module
  over the session's input instead of creating a temporary directory on the target, uploading the
  module and running it, so one SSH login per module run instead of about six (modules that copy
  files still upload them). Both of the ssh plugin's names for it are set, so an inventory cannot
  change it under either.
- No terminal is requested (`ansible_ssh_use_tty: false`; Ansible's default is `ssh -tt`). Posture
  never answers a sudo prompt (`sudo -n` only), and keys restricted with `restrict` or `no-pty`,
  common on scan accounts, refuse a terminal. A host whose sudoers says `requiretty` then fails
  the patch identity check, with sudo's reason.

Host-key checking is also the DNS defence. A hostname is resolved again when Ansible connects, and
a server at a swapped address cannot present the known key. PSRP with Kerberos authenticates the
server mutually, and certificate validation is enforced for TLS transports.
"""

from __future__ import annotations

import shlex
import shutil
from pathlib import Path
from typing import Any

from src.posture.tooling import path_with_posture_first

SYSTEM_KNOWN_HOSTS = "/etc/ssh/ssh_known_hosts"
_SSH_OPTIONS = (
    "-C",
    "-o ControlMaster=no",
    "-o ControlPath=none",
    "-o StrictHostKeyChecking=yes",
    "-o UpdateHostKeys=no",
    "-o VerifyHostKeyDNS=no",
    "-o KnownHostsCommand=none",
    f"-o GlobalKnownHostsFile={SYSTEM_KNOWN_HOSTS}",
    "-o ForwardAgent=no",
    "-o ForwardX11=no",
)


_NO_REUSE = ("-o ControlMaster=no", "-o ControlPath=none")
CONTROL_PERSIST_SECONDS = 60  # a master left behind (posture killed mid-run) exits this long after its last use
SOCKET_PATH_MAX = 103  # bytes in a Unix socket path: Linux allows 107, macOS and the BSDs 103
SSH_CONTROL_NAME = 40  # ssh's %C, a SHA-1 in hex
CONTROL_DIR_IN_IMAGE = "/tmp"  # noqa: S108 - inside the run's own container, which ends with the run


def ssh_executable() -> str:
    """The ssh posture's runs use (pinned in the enforced extra vars)."""
    return shutil.which("ssh") or "ssh"


def ssh_args(known_hosts: Path, control_dir: str | None = None) -> str:
    """Posture's ssh options. `control_dir` (connection reuse): the run's own socket directory,
    in place of `ControlMaster=no` / `ControlPath=none`."""
    if control_dir is None:
        options = list(_SSH_OPTIONS)
    else:
        options = [option for option in _SSH_OPTIONS if option not in _NO_REUSE]
        options += [
            "-o ControlMaster=auto",
            f"-o ControlPersist={CONTROL_PERSIST_SECONDS}s",
            "-o",
            shlex.quote(f"ControlPath={control_dir}/%C"),
        ]
    return " ".join([*options, "-o", shlex.quote(f"UserKnownHostsFile={known_hosts}")])


def enforced_extravars(known_hosts: Path, *, pipelining: bool = True, control_dir: str | None = None) -> dict[str, Any]:
    return {
        "ansible_host_key_checking": True,
        "ansible_ssh_host_key_checking": True,
        "ansible_pipelining": pipelining,
        "ansible_ssh_pipelining": pipelining,
        "ansible_ssh_args": ssh_args(known_hosts, control_dir),
        "ansible_ssh_common_args": "",
        "ansible_ssh_extra_args": "",
        "ansible_scp_extra_args": "",
        "ansible_sftp_extra_args": "",
        "ansible_ssh_executable": ssh_executable(),
        "ansible_ssh_use_tty": False,
        "ansible_psrp_cert_validation": "validate",
        "ansible_winrm_server_cert_validation": "validate",
    }


MAX_EVENT_RES = 9 << 20  # above runner.MAX_OUTPUT_CHARS (8 MiB) and the collectors' own caps


def run_envvars(
    known_hosts: Path,
    ansible_config: Path | None,
    overrides: dict[str, str] | None = None,
    *,
    pipelining: bool = True,
    control_dir: str | None = None,
) -> dict[str, str]:
    env = {
        **(overrides or {}),
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_PIPELINING": str(pipelining),
        "ANSIBLE_SSH_ARGS": ssh_args(known_hosts, control_dir),
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_INVENTORY_UNPARSED_FAILED": "True",
        "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "True",
        # ansible-runner empties a task's result above this many characters (700000 by default): a
        # collector's whole answer would vanish; posture caps what it keeps itself (runner.py)
        "MAX_EVENT_RES": str(MAX_EVENT_RES),
    }
    if ansible_config is not None:
        env["ANSIBLE_CONFIG"] = str(ansible_config)
    env["PATH"] = path_with_posture_first()
    return env
