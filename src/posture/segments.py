"""Segmented networks (posture.yaml `segments`): hosts posture reaches only through a jump host
in their zone.

A host belongs to the segment whose `networks` hold its connection target (what the scope guard
admitted and every run pins), or one of the target's DNS answers, or whose `fqdn_suffixes` end
the target name. A target matching two segments is refused: it would have two routes.

For a host in a segment with a jump host:
- SSH goes through the jump. `ProxyCommand` runs posture's own ssh to the jump host with
  `-W %h:%p`, a plain TCP forward: nothing runs on the jump host. That hop follows the same rules
  as a direct connection:
  - posture's known_hosts only, with strict host-key checking;
  - no agent or X11 forwarding, and no connection sharing;
  - no ssh_config (`-F /dev/null`), and only the named key (no agent).
- A WinRM or PSRP host is refused, because those cannot go through an SSH jump host. Windows over
  OpenSSH works.
- The network layer and discovery leave it alone, because the controller cannot reach it directly.
- A run with such a host runs here, never on Semaphore.

`max_parallel` caps a run's forks while the run includes any host of that segment.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import stat
import subprocess
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.executors.settings import _SSH_OPTIONS, SYSTEM_KNOWN_HOSTS
from src.posture.inventory.models import Host
from src.posture.inventory.resolve import Refusal, Resolution
from src.posture.net import canonical_ip, canonical_name

# Ansible templates connection variables per host, so one run can route each host its own way.
# The value it reads is an extra var, which no inventory can override.
JUMP_ARGS_VAR = "posture_jump_args"
COMMON_ARGS_TEMPLATE = "{{ " + JUMP_ARGS_VAR + "[inventory_hostname] | default('') }}"
# ssh expands %-tokens in a ProxyCommand and runs it with a shell; Ansible templates the value.
# A path outside this set could change the command, so it is refused.
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9/._+-]{1,4000}$")
NO_JUMP_CONNECTIONS = frozenset({"psrp", "winrm"})
CONNECT_TIMEOUT_SECONDS = 30
ALIVE_SECONDS, ALIVE_COUNT = 15, 4  # a jump host that stops answering ends the hop within a minute


class SegmentError(PostureError):
    """A segment's jump host cannot be used (a missing key, an unsafe path)."""


def _target(host: Host) -> str:
    return host.connect_target or host.name


def _in_networks(address: str, segment: Any) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip.version == net.version and ip in net for net in map(ipaddress.ip_network, segment.networks))


def _suffix_length(name: str, segment: Any) -> int:
    return max((len(x) for x in segment.fqdn_suffixes if name == x or name.endswith("." + x)), default=0)


def matches(host: Host, segments: Sequence[Any]) -> tuple[Any, ...]:
    """Every segment `host` falls in. An address target: the segments whose networks hold it. A
    name target: the segment with the longest suffix it falls under (the operator named it), else
    the segments whose networks hold one of its DNS answers (the controller's view: answers in two
    zones are two routes, and refused)."""
    target = _target(host)
    address = canonical_ip(target)
    if address:
        return tuple(s for s in segments if _in_networks(address, s))
    name = canonical_name(target) or ""
    by_suffix = [(n, s) for s in segments if (n := _suffix_length(name, s))]
    if by_suffix:
        return (max(by_suffix, key=lambda pair: pair[0])[1],)
    answers = [a for a in map(canonical_ip, host.resolved_addresses) if a]
    return tuple(s for s in segments if any(_in_networks(a, s) for a in answers))


def jump_segment(host: Host, segments: Sequence[Any]) -> Any | None:
    """The segment whose jump host reaches `host`, or None (reached directly). Ambiguous
    membership is refused at selection (screen), so the first match is the only one there."""
    return next((s for s in matches(host, segments) if s.jump is not None), None)


def _problem(host: Host, segments: Sequence[Any]) -> str | None:
    found = matches(host, segments)
    if len(found) > 1:
        return "segment_ambiguous:" + ",".join(s.name for s in found)
    if found and found[0].jump is not None and (host.connection or "ssh") in NO_JUMP_CONNECTIONS:
        return f"segment_no_route:{found[0].name}:{host.connection} cannot go through an SSH jump host"
    return None


def screen(result: Resolution, segments: Sequence[Any]) -> Resolution:
    """`result` with every admitted host that has no usable route moved to refused."""
    if not segments:
        return result
    admitted, refused = [], list(result.refused)
    for admission in result.admitted:
        problem = _problem(admission.host, segments)
        if problem:
            refused.append(Refusal(admission.host, (problem,)))
        else:
            admitted.append(admission)
    return replace(result, admitted=tuple(admitted), refused=tuple(refused))


def _safe(path: Path, what: str) -> str:
    text = str(path)
    if not _SAFE_PATH.fullmatch(text):
        raise SegmentError(f"{what} {text[:120]!r}: a jump host needs a path of letters, digits and / . _ + - only")
    return text


def identity_path(home: Any, jump: Any) -> Path:
    return home.root / "ssh" / jump.identity


def _identity(home: Any, jump: Any) -> str:
    path = identity_path(home, jump)
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise SegmentError(f"jump host key {path} is missing (posture.yaml segments: jump.identity)") from None
    if not stat.S_ISREG(info.st_mode):
        raise SegmentError(f"jump host key {path} is not a regular file")
    if info.st_mode & 0o077:
        raise SegmentError(f"jump host key {path} is readable by others: chmod 600 it")
    return _safe(path, "jump host key")


def proxy_command(segment: Any, home: Any, ssh: str) -> str:
    """The ProxyCommand that reaches `segment`'s hosts through its jump host."""
    jump = segment.jump
    argv = [_safe(Path(ssh), "ssh"), "-F", "/dev/null"]
    for option in _SSH_OPTIONS:
        argv += shlex.split(option)
    argv += ["-o", f"UserKnownHostsFile={_safe(home.known_hosts, 'known_hosts')}", "-o", "BatchMode=yes",
             "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "PermitLocalCommand=no",
             "-o", f"ConnectTimeout={CONNECT_TIMEOUT_SECONDS}", "-o", f"ServerAliveInterval={ALIVE_SECONDS}",
             "-o", f"ServerAliveCountMax={ALIVE_COUNT}", "-i", _identity(home, jump),
             "-p", str(jump.port), "-l", jump.user, "-W", "[%h]:%p", "--", jump.host]  # fmt: skip
    # [%h]: ssh reads an IPv6 target's colons as the port separator without brackets
    return " ".join(shlex.quote(arg) for arg in argv)


def jump_args(hosts: Sequence[Host], segments: Sequence[Any], home: Any, ssh: str) -> dict[str, str]:
    """{host name: ssh common args} for each host reached through a jump host."""
    found: dict[str, str] = {}
    for host in hosts:
        segment = jump_segment(host, segments)
        if segment is not None:
            found[host.name] = "-o " + shlex.quote("ProxyCommand=" + proxy_command(segment, home, ssh))
    return found


def routes(hosts: Sequence[Host], segments: Sequence[Any]) -> dict[str, str]:
    """{host name: "segment via user@jump:port"} for the ledger."""
    found = {}
    for host in hosts:
        segment = jump_segment(host, segments)
        if segment is not None:
            jump = segment.jump
            found[host.name] = f"{segment.name} via {jump.user}@{jump.host}:{jump.port}"
    return found


def forks(base: int | None, hosts: Sequence[Host], segments: Sequence[Any]) -> int | None:
    """The run's forks: the configured value, capped by every involved segment's max_parallel."""
    caps = {s.name: s.max_parallel for h in hosts for s in matches(h, segments) if s.max_parallel}
    values = [v for v in (base, *caps.values()) if v]
    return min(values) if values else None


def jump_networks(segments: Sequence[Any]) -> list[tuple[str, Any]]:
    """(segment name, network) for every network behind a jump host."""
    return [(s.name, ipaddress.ip_network(n)) for s in segments if s.jump for n in s.networks]


def _host_key_known(home: Any, jump: Any) -> bool:
    name = jump.host if jump.port == 22 else f"[{jump.host}]:{jump.port}"
    for path in (home.known_hosts, Path(SYSTEM_KNOWN_HOSTS)):
        if not path.is_file():
            continue
        try:
            done = subprocess.run(["ssh-keygen", "-F", name, "-f", str(path)], capture_output=True, timeout=30,  # noqa: S603, S607
                                  check=False)  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return False
        if done.returncode == 0 and done.stdout.strip():
            return True
    return False


def _row(home: Any, segment: Any) -> dict[str, Any]:
    row = {"name": segment.name, "networks": list(segment.networks), "fqdn_suffixes": list(segment.fqdn_suffixes),
           "max_parallel": segment.max_parallel, "jump": None, "problems": []}  # fmt: skip
    jump = segment.jump
    if jump is None:
        return row
    problems = []
    if not _host_key_known(home, jump):
        problems.append(f"the jump host's key is not in {home.known_hosts} (nor {SYSTEM_KNOWN_HOSTS})")
    try:
        _identity(home, jump)
    except SegmentError as exc:
        problems.append(str(exc))
    try:
        _safe(home.known_hosts, "known_hosts")
    except SegmentError as exc:
        problems.append(str(exc))
    return {**row, "jump": f"{jump.user}@{jump.host}:{jump.port}", "identity": str(identity_path(home, jump)),
            "problems": problems}  # fmt: skip


def status(ctx: Any) -> dict[str, Any]:
    """Read-only, no connection: each segment, its jump host, and what would stop a run through it
    (the jump host's key not known, its key file missing or readable by others)."""
    from src.posture.config.loader import load_posture_config

    segments = load_posture_config(ctx.home).config.segments
    rows = [_row(ctx.home, s) for s in segments]
    return {"segments": rows, "ready": not any(r["problems"] for r in rows)}
