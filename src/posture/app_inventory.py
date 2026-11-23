"""The full software inventory step of `posture scan --layer os_packages` (see
src/posture/scanners/applications.py for what is read and how it is matched).

After the package databases are collected, collect_inventory.yml runs posture's pinned Syft on
the hosts that were reached: one verified build per CPU type the tool store holds, passed as run
inputs, so no host ever runs a binary posture did not check. Hosts whose CPU type has no
installed build, hosts under an acknowledged IR hold (Syft runs a program and reads every file),
and controllers without Syft are reported as such and still get their OS scan. The setting
`software_inventory.enabled: false` turns the step off.

Everything a host sends is untrusted. The run has a byte budget (the runner stops it beyond),
files are read with bounds and only when the fetch succeeded, and `analyse_host` never raises for
a host's data: one host's broken or hostile inventory costs that host its application findings,
never the scan. Coverage is complete (findings may be marked fixed) only when Syft ran as root,
finished, and nothing in the inventory was malformed, truncated or far smaller than the last one.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.posture import sboms, segments
from src.posture.config.loader import load_posture_config
from src.posture.errors import PostureError
from src.posture.findings.models import Observation
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.regular import SAFE_READ, fdopen_regular
from src.posture.scanners import applications, os_packages
from src.posture.setup.engine import run_command
from src.posture.toolstore.store import ToolStore, ToolStoreError

PLAYBOOK = "collect_inventory.yml"
TOOL = "syft"
ARCHES = {"x86_64": "linux-x86_64", "aarch64": "linux-aarch64"}  # `uname -m` -> tool store platform
# not software installed on the host: kernel views, scratch space, removable or network mounts,
# container and image storage (images are a separate inventory) and the package manager's cache
EXCLUDE = (
    "./proc/**", "./sys/**", "./dev/**", "./run/**", "./tmp/**", "./var/tmp/**", "./mnt/**", "./media/**",
    "./var/lib/docker/**", "./var/lib/containerd/**", "./var/lib/containers/**", "./var/cache/apt/**",
    "./snap/**", "./var/lib/snapd/**", "./var/lib/kubelet/**", "./var/lib/lxc/**", "./var/lib/lxd/**",
    "./var/snap/lxd/**", "./home/*/.local/share/containers/**",
)  # fmt: skip
# mount points of these file system types are not walked: network shares and kernel views
SKIP_FS = (
    "nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "fuse.s3fs", "fuse.rclone", "fuse.gcsfuse", "ceph",
    "glusterfs", "fuse.glusterfs", "9p", "afs", "davfs", "fuse.davfs2", "beegfs", "lustre", "gpfs",
    "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs",
    "configfs", "fusectl", "pstore", "bpf", "mqueue", "hugetlbfs", "autofs", "binfmt_misc",
)  # fmt: skip
STATUS_MAX_BYTES = 256
OWNED_MAX_BYTES = 32 * 1024 * 1024
BUDGET_BYTES = applications.MAX_INVENTORY_BYTES + OWNED_MAX_BYTES + (1 << 20)  # per host, what the runner allows
MAX_FINDINGS_PER_HOST = 50_000  # per scanner; beyond it the rest are dropped and nothing is retired
# per scanner, as serialised in a batch; times APP_HOSTS_PER_BATCH (scanning) stays under a batch's 256 MB
MAX_FINDING_BYTES_PER_HOST = 24 * 1024 * 1024
SHRINK_LIMIT = 0.5  # as the OS scan: an inventory below half of the last one does not retire findings
HOST_SLACK_SECONDS = 300  # copy, fetch and cleanup on top of Syft's own limit
# what one host's data can raise while it is read and matched; the scan goes on without it
_HOST_ERRORS = (
    os_packages.ScanError, sboms.SbomError, OSError, ValueError, TypeError, KeyError, AttributeError,
    RecursionError, subprocess.TimeoutExpired,
)  # fmt: skip


@dataclass
class Collected:
    folder: Path | None = None  # <run>/collected, one sub-folder per host
    notes: dict[str, str] = field(default_factory=dict)  # host name -> why it has no inventory
    warning: str | None = None  # why no host has one (said once for the scan, not per host)


def _inputs(store: ToolStore, scratch: Path) -> dict[str, Path | bytes]:
    found: dict[str, Path | bytes] = {}
    for arch, platform in ARCHES.items():
        try:
            found[f"syft-{arch}"] = store.materialize(TOOL, ensure_private_dir(scratch / arch), platform)
        except ToolStoreError:
            continue
    return found


def _extravars(arches: list[str], timeout: int) -> dict[str, Any]:
    return {
        "posture_collect_inventory_arches": arches,
        "posture_collect_inventory_exclude": list(EXCLUDE),
        "posture_collect_inventory_skip_fs": list(SKIP_FS),
        "posture_collect_inventory_timeout": timeout,
        "posture_collect_inventory_max_bytes": applications.MAX_INVENTORY_BYTES,
        "posture_collect_inventory_owned_max_bytes": OWNED_MAX_BYTES,
        "posture_collect_budget_bytes": BUDGET_BYTES,  # the runner stops the run beyond it, per host
    }


def collect(ctx: Any, selection: Any, hosts: list[Host], actor: str, recorded_run: Any, active_lock: Any,
            held: frozenset[str] = frozenset()) -> Collected:  # fmt: skip
    """Run the inventory playbook on `hosts` (minus `held`). Never raises: a host's problem becomes
    its note and anything else a warning, and the OS scan goes on (and cleans up) either way."""
    notes = {h.name: "inventory: not taken on a host under an IR hold" for h in hosts if h.name in held}
    try:
        return _collect(ctx, selection, [h for h in hosts if h.name not in held], actor, recorded_run, active_lock,
                        notes)  # fmt: skip
    except (PostureError, ToolStoreError, OSError, ValueError) as exc:
        return Collected(notes=notes, warning=f"no software inventory: the run failed ({type(exc).__name__})")


def _collect(ctx: Any, selection: Any, hosts: list[Host], actor: str, recorded_run: Any, active_lock: Any,
             notes: dict[str, str]) -> Collected:  # fmt: skip
    config = load_posture_config(ctx.home).config
    settings = config.software_inventory
    notes = dict(notes)
    if not hosts or not settings.enabled:
        return Collected(notes=notes)
    store = ToolStore(ctx.home, active_lock(ctx), config.tool_store)
    with tempfile.TemporaryDirectory(prefix="posture-inventory-") as scratch:
        inputs = _inputs(store, Path(scratch))
        if not inputs:
            return Collected(notes=notes, warning="no software inventory: Syft is not installed "
                                                  "(crowdsentinel posture tools install syft); OS packages only")  # fmt: skip
        arches = sorted(name.removeprefix("syft-") for name in inputs)
        per_host = settings.timeout_seconds + HOST_SLACK_SECONDS
        # hosts run in rounds of `forks` (zones can lower it), each round within Syft's limit on the host
        forks = segments.forks(config.executor.ansible_runner.forks, hosts, config.segments) or 5
        rounds = math.ceil(len(hosts) / max(1, forks))
        outcome, _ = recorded_run(ctx, selection, PLAYBOOK, tuple(hosts), actor,
                                  _extravars(arches, settings.timeout_seconds),
                                  inputs={**inputs, "syft-owned.tmpl": applications.OWNED_TEMPLATE},
                                  timeouts=(min(86_400, (rounds + 1) * per_host), per_host))  # fmt: skip
    folder = ctx.home.runs_dir / outcome.run_id / "collected"
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        shutil.rmtree(folder, ignore_errors=True)
        outside = "inventory: the run touched hosts outside the selection"
        return Collected(notes={**notes, **dict.fromkeys((h.name for h in hosts), outside)})
    notes |= {r.host: f"inventory: {r.status} ({r.detail})" for r in outcome.hosts if r.status != "ok"}
    for host in hosts:
        fetch = (outcome.outputs.get(host.name) or {}).get("fetch")
        if host.name not in notes and (not fetch or fetch.get("failed") or fetch.get("skipped")):
            notes[host.name] = "inventory: the files did not come back intact from the host: not used"
    return Collected(folder, notes)


@dataclass
class HostApps:
    sbom: bytes | None = None
    components: int = 0
    complete: bool = False
    observations: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    baseline: int = 0  # what the host record keeps to compare the next inventory with (see sboms)


def _small(path: Path, limit: int) -> bytes | None:
    """At most `limit` + 1 bytes of a regular file (never a link, device or FIFO), None if absent."""
    try:
        fd = os.open(path, SAFE_READ)
    except OSError:
        return None
    opened = fdopen_regular(fd)
    if opened is None:
        return None
    with opened[0] as handle:
        return handle.read(limit + 1)


def _accepted(observed: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """The observations a findings batch accepts, capped; one invalid observation must not get the
    whole batch (every host's findings with it) refused."""
    valid: list[dict[str, Any]] = []
    invalid, size = 0, 0
    for observation in observed:
        try:
            Observation.model_validate(observation)
        except ValidationError:
            invalid += 1
            continue
        size += len(json.dumps(observation))
        if len(valid) >= MAX_FINDINGS_PER_HOST or size > MAX_FINDING_BYTES_PER_HOST:
            return valid, [
                *_invalid(invalid),
                "inventory: more findings than posture keeps per host: the rest were left out",
            ]
        valid.append(observation)
    return valid, _invalid(invalid)


def _invalid(count: int) -> list[str]:
    return [f"inventory: {count} findings were not valid and were left out"] if count else []


def _report(tool: str, binary: Path, sbom: Path, home: PostureHome, found: applications.AppInventory,
            host_id: str) -> list[dict[str, Any]]:  # fmt: skip
    if tool == "trivy":
        report = os_packages.trivy_sbom_report(run_command, binary, sbom, home)
        return os_packages.trivy_observations(report, host_id, applications.LAYER, found.paths)
    report = os_packages.grype_report(run_command, binary, f"sbom:{sbom}", home)
    return os_packages.grype_observations(report, host_id, applications.LAYER, found.paths, found.identity)


def match(binaries: dict[str, Path], scanners: tuple[str, ...], found: applications.AppInventory, sbom: Path,
          host_id: str, home: PostureHome) -> tuple[dict[str, list[dict[str, Any]]], list[str]]:  # fmt: skip
    """Each scanner's application findings for an inventory (only what a batch accepts), and what
    failed or was left out (any of it: nothing is retired)."""
    observed, problems = {}, []
    for tool in scanners:
        try:
            raw = _report(tool, binaries[tool], sbom, home, found, host_id)
        except subprocess.TimeoutExpired:
            problems.append(f"inventory: {tool} ran out of time")
            continue
        except (os_packages.ScanError, OSError) as exc:
            problems.append(f"inventory: {tool}: {exc}")
            continue
        observed[tool], left_out = _accepted(raw)
        problems += [f"{p} ({tool})" for p in left_out]
    return observed, problems


def _previous(home: PostureHome, host_id: str) -> int | None:
    """The count the last inventory able to judge the host had (sboms.HostInventory.applications_baseline)."""
    try:
        record = sboms.load(home, host_id)
    except sboms.SbomError:
        return None
    if record is None:
        return None
    return record.applications_baseline or (record.applications if record.applications_complete else None)


def analyse_host(collected: Collected, binaries: dict[str, Path], scanners: tuple[str, ...], host: Host,
                 scratch: Path, home: PostureHome) -> HostApps:  # fmt: skip
    """One host's application findings. Never raises for the host's data. Whatever happens, the
    count the next inventory is compared with carries over (see sboms.HostInventory)."""
    previous = _previous(home, host.host_id)
    if collected.folder is None or host.name in collected.notes:
        notes = [collected.notes[host.name]] if host.name in collected.notes else []
        return HostApps(notes=notes, baseline=previous or 0)
    try:
        return _analyse(collected.folder / host.name, binaries, scanners, host, scratch, home, previous)
    except _HOST_ERRORS as exc:
        reason = str(exc)[:300] if isinstance(exc, os_packages.ScanError) else type(exc).__name__
        return HostApps(notes=[f"inventory: not used ({reason})"], baseline=previous or 0)


def _analyse(folder: Path, binaries: dict[str, Path], scanners: tuple[str, ...], host: Host, scratch: Path,
             home: PostureHome, previous: int | None) -> HostApps:  # fmt: skip
    text = (_small(folder / applications.STATUS_FILE, STATUS_MAX_BYTES) or b"").decode("ascii", "replace")
    complete, note = applications.status(text)
    result = HostApps(notes=[note] if note else [], baseline=previous or 0)
    content = _small(folder / applications.INVENTORY_FILE, applications.MAX_INVENTORY_BYTES)
    if content is None:
        result.notes.append("inventory: no inventory came back from the host")
        return result
    owned = (_small(folder / applications.OWNED_FILE, OWNED_MAX_BYTES) or b"")[:OWNED_MAX_BYTES]
    found = applications.read(content, applications.owned(owned.decode("ascii", "replace")))
    problems = list(found.problems)
    shrank = bool(previous) and found.components < (previous or 0) * SHRINK_LIMIT
    if shrank:
        problems.append(f"inventory: shrank from {previous} to {found.components} components: nothing is retired "
                        "(the next scan confirms a real change)")  # fmt: skip
    path = scratch / "applications.cdx.json"
    path.write_bytes(found.sbom)
    result.observations, failed = match(binaries, scanners, found, path, host.host_id, home)
    result.sbom, result.components = found.sbom, found.components
    result.complete = complete and not problems and not failed
    # an inventory that could judge the host (root, finished, nothing malformed or truncated, both
    # scanners matched) sets the count the next one is compared with, even when it shrank (so the
    # next scan confirms a real change); anything less keeps the last one
    judged = complete and not failed and not found.problems
    result.baseline = found.components if judged else (previous or 0)
    kinds = ", ".join(f"{k} {n}" for k, n in found.kinds.items()) or "none"
    inside = f"; {found.os_owned} inside OS package files, left to the OS package scan" if found.os_owned else ""
    result.notes += [*problems, *failed, f"applications: {found.components} components ({kinds}){inside}"]
    return result
