"""The commands a person runs on a Linux host to fix one of posture's own Linux findings, the same
change the host-fix plan makes (src/posture/remediation/host_fix.py), written from the same action
(src/posture/remediation/linux_fixes.py). Every value from the finding is quoted for the shell
(`shlex.quote`); the commands run as root.
"""

from __future__ import annotations

import shlex
from typing import Any

Q = "/var/lib/crowdsentinel-quarantine/by-hand"
_MOVE = f"install -d -m 0700 {Q} && mv -- {{p}} {Q}/"


def _q(value: Any) -> str:
    return shlex.quote(str(value))


def unit_off(port: int) -> str:
    """Stop and disable the systemd unit whose process listens on this TCP port."""
    return (
        f"pid=$(ss -Hltnp 'sport = :{int(port)}' | grep -o 'pid=[0-9]*' | head -n 1 | cut -d= -f2) && "
        "unit=$(sed -n 's#^0::.*/\\([^/]*\\.service\\)$#\\1#p' \"/proc/$pid/cgroup\") && "
        'systemctl disable --now -- "$unit"'
    )


def commands(action: dict[str, Any]) -> tuple[str, list[str]]:  # noqa: C901, PLR0912 - one branch per action
    """(the change in plain words, the commands that make it)."""
    kind, p = action["action"], _q(action.get("path", ""))
    if kind == "drop_setid":
        return "Remove the set-user-id and set-group-id bits.", [f"chmod u-s,g-s -- {p}"]
    if kind == "drop_world_write":
        return "Remove write for every account.", [f"chmod o-w -- {p}"]
    if kind == "drop_others_write":
        return "Remove write for group and others.", [f"chmod go-w -- {p}"]
    if kind == "add_sticky":
        return "Add the sticky bit: no account may delete or rename another's files there.", [f"chmod +t -- {p}"]
    if kind in ("quarantine", "quarantine_running"):
        unit = action.get("path", "").rsplit("/", 1)[-1]
        steps = [f"systemctl disable --now -- {_q(unit)}"] if unit.endswith((".service", ".timer", ".socket")) else []
        steps += [f"fuser -k -TERM -- {p}"] if kind == "quarantine_running" else []
        return ("Move it into a root-only quarantine folder (kept, not deleted; no package installed it).",
                [*steps, _MOVE.format(p=p)])  # fmt: skip
    if kind == "restore_package_file":
        aside = f"mv -- {p} {p}.posture-aside && " if action.get("path", "").startswith("/etc/") else ""
        return ("Put the package's own copy back (it differs from what its package installed).", [
            f"pkg=$(dpkg-query -S -- {p} | grep -v '^diversion' | head -n 1 | cut -d: -f1 | cut -d, -f1) && [ -n \"$pkg\" ] && {aside}"
            "apt-get install --reinstall -o Dpkg::Options::=--force-confmiss -o Dpkg::Options::=--force-confold \"$pkg\""
            "    # Debian, Ubuntu",
            f"pkg=$(rpm -qf --qf '%{{NAME}}' -- {p}) && [ -n \"$pkg\" ] && {aside}dnf reinstall -y \"$pkg\"    # RHEL, Fedora, SUSE (zypper in -f)"])  # fmt: skip
    if kind == "lock_account":
        return "Lock the account (password and expiry): nobody logs in with it.", [
            f"usermod -L -e 1 -- {_q(action['account'])}"
        ]
    if kind == "restart_service":
        unit = _q(action["unit"])
        return ("Restart it: it still runs as root from before what changed its user was removed.",
                [f"systemctl restart -- {unit}", f"systemctl show -p MainPID --value -- {unit}    # then check its user"])  # fmt: skip
    if kind == "remove_uid0_account":
        account = _q(action["account"])
        return ("Remove the extra account with user id 0 (only root should have it). userdel refuses while root's "
                "processes run, so take out its lines by hand.", [
            f"vipw       # delete the line that starts {account}:",
            f"vipw -s    # delete the line that starts {account}:",
        ])  # fmt: skip
    if kind == "primary_group_users":
        return (f"Make `users` its primary group instead of {action['group']}.",
                [f"usermod -g users -- {_q(action['account'])}"])  # fmt: skip
    if kind == "leave_group":
        return (f"Take it out of {action['group']}.",
                [f"gpasswd -d {_q(action['account'])} {_q(action['group'])}"])  # fmt: skip
    if kind == "drop_caps":
        return "Remove its file capabilities.", [f"setcap -r -- {p}"]
    if kind == "disable_port_unit":
        port = int(action["port"])
        return (f"Stop and disable the service serving tcp/{port} (clear text).", [unit_off(port)])
    if kind == "stop_listener":
        return (f"Stop the {action['path']} processes serving tcp/{int(action['port'])}.",
                [f"fuser -k -TERM {int(action['port'])}/tcp"])  # fmt: skip
    if kind == "edit_file":
        return _edit(action)
    return "", []


def _edit(action: dict[str, Any]) -> tuple[str, list[str]]:
    edit = action["edit"]
    if edit == "sshd":
        keyword, value = action["keyword"], action["value"]
        if action.get("match"):
            return (f"Remove `{keyword} yes` from the Match blocks of sshd_config.",
                    [f"grep -n -i '^[[:space:]]*{keyword}' /etc/ssh/sshd_config", "sshd -t && systemctl reload ssh"])  # fmt: skip
        return (f"Set `{keyword} {value}` first in sshd_config (sshd keeps the first value it reads).",
                [f"sed -i '1i {keyword} {value}' /etc/ssh/sshd_config && sshd -t && systemctl reload ssh"])  # fmt: skip
    if edit == "cron":
        return ("Comment out the cron line (the finding quotes it).",
                [f"grep -n . {_q(action['path'])}", f"${{EDITOR:-vi}} {_q(action['path'])}    # then `#` the line"])  # fmt: skip
    if edit == "key":
        accounts = " ".join(_q(a) for a in action["accounts"])
        return (f"Comment out the key {action['key']} in the account's authorized_keys.",
                [f"for a in {accounts}; do h=$(getent passwd \"$a\" | cut -d: -f6); for f in \"$h/.ssh/authorized_keys\" "
                 "\"$h/.ssh/authorized_keys2\"; do [ -f \"$f\" ] || continue; n=0; while IFS= read -r l; do n=$((n+1)); "
                 "case \"$l\" in ''|'#'*) continue ;; esac; printf '%s\\n' \"$l\" | ssh-keygen -lf - 2>/dev/null | "
                 f"grep -qF -- {_q(action['key'] + ' ')} && sed -i \"${{n}}s/^/# disabled: /\" \"$f\"; done < \"$f\"; done; done"])  # fmt: skip
    if edit == "sudo":
        who = action["principal"]
        pattern = _q(f"^[[:space:]]*{who}[[:space:],]")
        return (f"Disable the sudo rule that grants {who} root.",
                [f"grep -rn -E {pattern} /etc/sudoers /etc/sudoers.d    # the rule's file and line",
                 "visudo    # `#` the line it showed (a file in /etc/sudoers.d: visudo -f that file)"])  # fmt: skip
    if edit == "pam_route":
        return ("Disable the line of this PAM file that lets someone log in with no password (the finding names "
                "it), or change its control where disabling it would lock everyone out (a control that jumps over "
                "pam_deny on every return, such as default=1); the plan does it when one line alone can be disabled "
                "safely, checked with posture's login judge.",
                [f"grep -n . {_q(action['path'])}", f"${{EDITOR:-vi}} {_q(action['path'])}    # then `#` the line the finding names"])  # fmt: skip
    if edit == "pam":
        name = action["path"].rsplit("/", 1)[-1]
        return ("Take its lines out of the PAM files, then move it into quarantine.",
                [f"grep -rn -F -- {_q(name)} /etc/pam.d    # `#` each line it shows",
                 _MOVE.format(p=_q(action["path"]))])  # fmt: skip
    if edit == "repo" and action["path"].endswith(".repo"):
        setting = "gpgcheck" if action["rule"] == "hardening.repo_unsigned" else "sslverify"
        return (f"Turn {setting} back on for that repository.",
                [f"dnf config-manager --save --setopt={_q(action['section'] + '.' + setting + '=1')}"])  # fmt: skip
    if edit == "repo":
        return ("Remove trusted=yes and the other insecure options from the apt source.",
                [f"sed -i -E -e 's/(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)=yes ?//I' "
                 f"-e 's/^(Trusted|Allow-Insecure|Allow-Weak|Allow-Downgrade-To-Insecure): *yes/# &/I' {_q(action['path'])}",
                 "apt-get update"])  # fmt: skip
    return "", []
