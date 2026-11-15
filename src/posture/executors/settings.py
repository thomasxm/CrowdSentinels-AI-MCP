"""Settings posture enforces on every Ansible run (plan §12): whatever the inventory says, target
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
  less strict, ssh session is never reused.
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


def ssh_args(known_hosts: Path) -> str:
    return " ".join([*_SSH_OPTIONS, "-o", shlex.quote(f"UserKnownHostsFile={known_hosts}")])


def enforced_extravars(known_hosts: Path) -> dict[str, Any]:
    return {
        "ansible_host_key_checking": True,
        "ansible_ssh_host_key_checking": True,
        "ansible_ssh_args": ssh_args(known_hosts),
        "ansible_ssh_common_args": "",
        "ansible_ssh_extra_args": "",
        "ansible_scp_extra_args": "",
        "ansible_sftp_extra_args": "",
        "ansible_ssh_executable": shutil.which("ssh") or "ssh",
        "ansible_ssh_use_tty": False,
        "ansible_psrp_cert_validation": "validate",
        "ansible_winrm_server_cert_validation": "validate",
    }


MAX_EVENT_RES = 9 << 20  # above runner.MAX_OUTPUT_CHARS (8 MiB) and the collectors' own caps


def run_envvars(
    known_hosts: Path, ansible_config: Path | None, overrides: dict[str, str] | None = None
) -> dict[str, str]:
    env = {
        **(overrides or {}),
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_SSH_ARGS": ssh_args(known_hosts),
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
