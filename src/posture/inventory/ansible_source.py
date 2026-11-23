"""Hosts via `ansible-inventory --list`.

Every Ansible inventory source works: static INI/YAML and dynamic plugins (aws_ec2, azure_rm,
gcp_compute, netbox, microsoft.ad.ldap, ...). Sources come from posture.yaml, which the operator
controls; they are never taken from MCP tool arguments. The process environment is the
operator's (cloud plugins need their credentials); the working directory is the posture home,
so a stray `ansible.cfg` in whatever directory the server was started from is not picked up.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from src.posture.errors import InventoryError
from src.posture.inventory.models import UNKNOWN_ASSET_CLASS, Host
from src.posture.net import canonical_ip, canonical_name
from src.posture.tooling import ansible_tool, path_with_posture_first

__all__ = ["InventoryError", "find_ansible_inventory", "load_inventory", "parse_inventory_json"]

IMPLICIT_GROUPS = frozenset({"all", "ungrouped"})
# Variables connection plugins read as the address to connect to (ssh, psrp, winrm).
TARGET_VARS = ("ansible_host", "ansible_ssh_host", "ansible_psrp_host", "ansible_winrm_host")
MAX_DETAIL_CHARS = 2000  # enough to diagnose a failing source without unbounded output
# Fail closed: an inventory source that does not parse is an error, not an empty host list.
STRICT_PARSE_ENV = {
    "ANSIBLE_INVENTORY_UNPARSED_FAILED": "True",
    "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "True",
    "ANSIBLE_NOCOLOR": "1",
}


def find_ansible_inventory() -> str | None:
    """posture's own ansible-inventory (see tooling.py), then PATH."""
    return ansible_tool("ansible-inventory")


def _run(command: list[str], timeout: int, workdir: Path | None, ansible_config: Path | None) -> str:
    env = {**os.environ, **STRICT_PARSE_ENV, "PATH": path_with_posture_first()}
    if ansible_config is not None:
        env["ANSIBLE_CONFIG"] = str(ansible_config)
    try:
        completed = subprocess.run(  # fixed argv, no shell
            command, capture_output=True, text=True, timeout=timeout, check=False, env=env, cwd=workdir
        )
    except subprocess.TimeoutExpired as exc:
        raise InventoryError(f"ansible-inventory timed out after {timeout}s") from exc
    except OSError as exc:
        raise InventoryError(f"cannot run ansible-inventory ({exc.strerror})") from exc
    if completed.returncode != 0:
        raise InventoryError(
            f"ansible-inventory failed (exit {completed.returncode})",
            detail=completed.stderr.strip()[-MAX_DETAIL_CHARS:] or None,
        )
    return completed.stdout


def load_inventory(
    sources: Sequence[str],
    timeout_seconds: int = 120,
    *,
    workdir: Path | None = None,
    ansible_config: Path | None = None,
) -> tuple[Host, ...]:
    if not sources:
        raise InventoryError("no inventory sources configured (posture.yaml: inventory.sources)")
    paths = [Path(source).expanduser() for source in sources]
    missing = [str(path) for path in paths if not path.exists()]
    if missing:
        raise InventoryError(f"inventory source not found: {', '.join(missing)}")
    binary = find_ansible_inventory()
    if binary is None:
        raise InventoryError("ansible-inventory not found: install the posture extra")
    command = [binary, "--list", *(arg for path in paths for arg in ("-i", str(path)))]
    output = _run(command, timeout_seconds, workdir, ansible_config)
    try:
        return parse_inventory_json(json.loads(output))
    except json.JSONDecodeError as exc:
        raise InventoryError("ansible-inventory returned invalid JSON") from exc


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in value) if isinstance(value, list | tuple) else ()


def parse_inventory_json(data: Any) -> tuple[Host, ...]:
    """Turn `ansible-inventory --list` output into hosts with transitive group membership."""
    if not isinstance(data, Mapping):
        raise InventoryError("unexpected ansible-inventory output (not a JSON object)")
    meta = data.get("_meta")
    hostvars = meta.get("hostvars", {}) if isinstance(meta, Mapping) else {}
    hostvars = hostvars if isinstance(hostvars, Mapping) else {}
    groups = {str(name): entry for name, entry in data.items() if name != "_meta" and isinstance(entry, Mapping)}
    direct = {name: _strings(entry.get("hosts")) for name, entry in groups.items()}
    children = {name: _strings(entry.get("children")) for name, entry in groups.items()}
    membership = _memberships(direct, children)
    names = sorted({str(name) for name in hostvars} | {host for hosts in direct.values() for host in hosts})
    return tuple(_host(name, _vars(hostvars.get(name)), membership.get(name, ())) for name in names)


def _vars(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _subtree_hosts(group: str, direct, children, seen: frozenset[str]) -> frozenset[str]:
    if group in seen:
        return frozenset()
    seen = seen | {group}
    nested = (_subtree_hosts(child, direct, children, seen) for child in children.get(group, ()))
    return frozenset(direct.get(group, ())).union(*nested)


def _memberships(direct, children) -> dict[str, tuple[str, ...]]:
    pairs = (
        (host, group)
        for group in set(direct) | set(children)
        if group not in IMPLICIT_GROUPS
        for host in _subtree_hosts(group, direct, children, frozenset())
    )
    collected: dict[str, set[str]] = {}
    for host, group in pairs:
        collected.setdefault(host, set()).add(group)
    return {host: tuple(sorted(groups)) for host, groups in collected.items()}


def _fqdn(value: Any) -> str | None:
    if not value or canonical_ip(value) is not None:
        return None
    name = canonical_name(value)
    return name if name and "." in name else None


def _addresses(connect_target: str, extra: Any) -> tuple[str, ...]:
    candidates = (connect_target, *_strings(extra))
    return tuple(dict.fromkeys(a for a in (canonical_ip(c) for c in candidates) if a))


def _optional_str(value: Any) -> str | None:
    return (str(value).strip() or None) if value is not None else None


def _connection(value: Any) -> str | None:
    """`ansible.builtin.psrp` and `psrp` name the same plugin; keep the short form for builtins."""
    name = _optional_str(value)
    if name is None:
        return None
    lowered = name.lower()
    for prefix in ("ansible.builtin.", "ansible.legacy."):
        if lowered.startswith(prefix):
            return lowered[len(prefix) :]
    return lowered


def _connect_target(name: str, hostvars: Mapping[str, Any]) -> tuple[str, str | None]:
    """Where Ansible will connect. Connection plugins also read their own aliases, and for ssh
    `ansible_ssh_host` beats `ansible_host`, so any disagreement between them is refused."""
    values = {str(hostvars[var]).strip() for var in TARGET_VARS if str(hostvars.get(var) or "").strip()}
    if len(values) > 1:
        return name, "connect_target_ambiguous"
    return (values.pop() if values else name), None


CONNECT_VARS = ("ansible_user", "ansible_port", "ansible_python_interpreter", "ansible_become", "ansible_become_method",
                "ansible_become_user", "ansible_shell_type", "ansible_shell_executable")  # fmt: skip


def _connect_vars(hostvars: Mapping[str, Any]) -> tuple[tuple[str, Any], ...]:
    """The allowlisted, non-secret connection settings (scalars only) an external executor needs."""
    found: list[tuple[str, Any]] = []
    for name in CONNECT_VARS:
        value = hostvars.get(name)
        if isinstance(value, str) and name == "ansible_port" and value.strip().isdigit():
            value = int(value)  # "22" and 22 are one port
        if isinstance(value, bool) or (isinstance(value, int) and 0 < value < 65536):
            found = [*found, (name, value)]
        elif isinstance(value, str) and value.strip() and len(value) <= 256 and value.isprintable():
            found = [*found, (name, value.strip())]
    return tuple(found)


def _host(name: str, hostvars: Mapping[str, Any], groups: tuple[str, ...]) -> Host:
    connect_target, target_problem = _connect_target(name, hostvars)
    connect_is_ip = canonical_ip(connect_target) is not None
    return Host(
        name=name,
        host_id=str(hostvars.get("posture_host_id") or name),
        fqdn=_fqdn(hostvars.get("posture_fqdn")) or _fqdn(name) or _fqdn(connect_target),
        addresses=_addresses(connect_target, hostvars.get("posture_addresses")),
        groups=groups,
        asset_class=str(hostvars.get("posture_asset_class") or UNKNOWN_ASSET_CLASS),
        connection=_connection(hostvars.get("ansible_connection")),
        ad_ou=_optional_str(hostvars.get("posture_ad_ou")),
        connect_name=None if connect_is_ip else canonical_name(connect_target) or connect_target.lower(),
        shell_type=_optional_str(hostvars.get("ansible_shell_type")),
        connect_target=connect_target,
        target_problem=target_problem,
        publicly_exposed=_flag(hostvars.get("posture_publicly_exposed")),
        mission_impact=_choice(hostvars.get("posture_mission_impact"), MISSION_IMPACTS),
        patch_user=_windows_or_posix_user(hostvars),
        patch_key=bool(str(hostvars.get("posture_patch_private_key_file") or "").strip()),
        patch_password=bool(str(hostvars.get("posture_patch_password_file") or "").strip()),
        onboard_user=_patch_user(hostvars.get("posture_onboard_user")),
        onboard_key=bool(str(hostvars.get("posture_onboard_private_key_file") or "").strip()),
        criticality=_choice(hostvars.get("posture_criticality"), CRITICALITIES),
        **_health_checks(hostvars.get("posture_health_checks")),
        ring=_ring(hostvars.get("posture_ring")),
        platform=_choice(hostvars.get("posture_platform"), PLATFORMS),
        connect_vars=_connect_vars(hostvars),
        audit_user=_audit_user(hostvars.get("posture_audit_user")),
        audit_password=bool(str(hostvars.get("posture_audit_password_file") or "").strip()),
        ad_domain=_ad_domain(hostvars.get("posture_ad_domain")),
        login_keys=_login_keys(hostvars),
    )


KEY_FILE_VARS = ("ansible_ssh_private_key_file", "ansible_private_key_file", "posture_patch_private_key_file",
                 "posture_onboard_private_key_file")  # fmt: skip
MAX_PUBLIC_KEY = 16 << 10


def _login_keys(hostvars: Mapping[str, Any]) -> tuple[str, ...] | None:
    """The fingerprints (SHA256:...) of the public keys beside the key files posture logs in with;
    None when a key file has no readable `.pub`, or no key file is named (an agent's key, a
    password): posture then cannot tell which keys are its own."""
    import base64
    import hashlib

    files = [str(hostvars.get(name) or "").strip() for name in KEY_FILE_VARS]
    files = [f for f in files if f]
    found: list[str] = []
    for file in files:
        try:
            with open(os.path.expanduser(file) + ".pub", "rb") as handle:
                words = handle.read(MAX_PUBLIC_KEY).split()
        except OSError:
            return None
        blob = next(
            (words[i + 1] for i, w in enumerate(words[:-1]) if w.startswith((b"ssh-", b"ecdsa-", b"sk-"))), None
        )
        try:
            raw = base64.b64decode(blob or b"", validate=True)
        except ValueError:
            return None
        if not raw:
            return None
        found.append("SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="))
    return tuple(sorted(set(found))) if found else None


MISSION_IMPACTS = ("low", "medium", "high")
PLATFORMS = ("freebsd",)  # posture_platform: hosts posture collects from without Python
CRITICALITIES = ("low", "medium", "high", "critical")
_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")


MAX_HEALTH_CHECKS = 20
_HEALTH = {
    "tcp": re.compile(r"[1-9][0-9]{0,4}"),
    "systemd": re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}"),  # never an option such as --help
    "http": re.compile(r"https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/?=&%-]{0,200})?"),
}


def _health_checks(value: Any) -> dict[str, Any]:
    """posture_health_checks: a list of {tcp: <port>} / {systemd: <unit>} / {http: <local URL>},
    checked on the host before and after a change. Anything else is a problem the apply step
    refuses on, never a check silently dropped."""
    if value is None:
        return {}
    if not isinstance(value, list) or len(value) > MAX_HEALTH_CHECKS:
        return {"health_problem": f"posture_health_checks must be a list of at most {MAX_HEALTH_CHECKS} checks"}
    checks = []
    for item in value:
        kind, target = next(iter(item.items())) if isinstance(item, Mapping) and len(item) == 1 else ("", "")
        target = str(target).strip()
        pattern = _HEALTH.get(str(kind))
        if pattern is None or not pattern.fullmatch(target) or (kind == "tcp" and int(target) > 65535):
            return {
                "health_problem": f"unusable health check {str(item)[:80]!r} (tcp: port, systemd: unit, http: local URL)"
            }
        checks.append((str(kind), target))
    return {"health_checks": tuple(checks)}


_RING = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


def _ring(value: Any) -> str | None:
    text = str(value).strip().lower() if value is not None else ""
    return text if _RING.fullmatch(text) else None


def _patch_user(value: Any) -> str | None:
    """A POSIX user name; anything else (a template, a list) is not a usable patch identity."""
    text = str(value).strip() if value is not None else ""
    return text if _USER.fullmatch(text) else None


_AUDIT_USER = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9.-]{0,14}\\)?[A-Za-z0-9][A-Za-z0-9._-]{0,19}")


_AD_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[.])+[a-z0-9-]{1,63}")


def _ad_domain(value: Any) -> str | None:
    """A DNS domain name (lower-cased); anything else names no domain."""
    text = str(value).strip().lower() if isinstance(value, str) else ""
    return text if len(text) <= 253 and _AD_DOMAIN.fullmatch(text) else None


def _windows_or_posix_user(hostvars: Mapping[str, Any]) -> str | None:
    """posture_patch_user: a Windows account name on a Windows host (PSRP/WinRM), else a POSIX one."""
    windows = _connection(hostvars.get("ansible_connection")) in {"psrp", "winrm"} or str(
        hostvars.get("ansible_shell_type") or ""
    ) in {"powershell", "cmd"}
    value = hostvars.get("posture_patch_user")
    return _audit_user(value) if windows else _patch_user(value)


def _audit_user(value: Any) -> str | None:
    """A Windows account name (`user` or `DOMAIN\\user`); anything else is no audit identity."""
    text = str(value).strip() if value is not None else ""
    return text if _AUDIT_USER.fullmatch(text) else None


_TRUE, _FALSE = {"true", "yes", "1", "on"}, {"false", "no", "0", "off"}


def _flag(value: Any) -> bool | None:
    """A boolean inventory variable; anything else is "not stated" (never a guess)."""
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower() if value is not None else ""
    return True if text in _TRUE else False if text in _FALSE else None


def _choice(value: Any, allowed: tuple[str, ...]) -> str | None:
    text = str(value).strip().lower() if value is not None else ""
    return text if text in allowed else None
