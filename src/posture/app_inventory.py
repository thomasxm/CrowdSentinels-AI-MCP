"""The full software inventory step of `posture scan --layer os_packages` (see
src/posture/scanners/applications.py for what is read and how it is matched).

After the package databases are collected, collect_inventory.yml runs posture's pinned Syft on
the hosts that were reached: one verified build per CPU type the tool store holds, passed as run
inputs, so no host ever runs a binary posture did not check. Hosts whose CPU type has no
installed build, and controllers without Syft, are reported as such and still get their OS scan.
"""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.scanners import applications, os_packages
from src.posture.setup.engine import run_command
from src.posture.toolstore.store import ToolStore, ToolStoreError

PLAYBOOK = "collect_inventory.yml"
TOOL = "syft"
ARCHES = {"x86_64": "linux-x86_64", "aarch64": "linux-aarch64"}  # `uname -m` -> tool store platform
# not software installed on the host: kernel views, scratch space, removable or network mounts,
# container storage (images are a separate inventory) and the package manager's download cache
EXCLUDE = (
    "./proc/**", "./sys/**", "./dev/**", "./run/**", "./tmp/**", "./var/tmp/**", "./mnt/**", "./media/**",
    "./var/lib/docker/**", "./var/lib/containerd/**", "./var/lib/containers/**", "./var/cache/apt/**",
)  # fmt: skip
STATUS_MAX_BYTES = 256
OWNED_MAX_BYTES = 32 * 1024 * 1024


@dataclass
class Collected:
    folder: Path | None = None  # <run>/collected, one sub-folder per host
    notes: dict[str, str] = field(default_factory=dict)  # host name -> why it has no inventory
    warning: str | None = None  # why no host has one (said once for the scan, not per host)


def collect(ctx: Any, selection: Any, hosts: list[Host], actor: str, recorded_run: Any, active_lock: Any) -> Collected:
    """Run the inventory playbook on `hosts`. Never raises for a host problem: those become notes."""
    if not hosts:
        return Collected()
    config = load_posture_config(ctx.home).config
    store = ToolStore(ctx.home, active_lock(ctx), config.tool_store)
    with tempfile.TemporaryDirectory(prefix="posture-inventory-") as scratch:
        inputs: dict[str, Path | bytes] = {}
        for arch, platform in ARCHES.items():
            try:
                inputs[f"syft-{arch}"] = store.materialize(TOOL, ensure_private_dir(Path(scratch) / arch), platform)
            except ToolStoreError:
                continue
        if not inputs:
            return Collected(warning="no software inventory: Syft is not installed "
                                     "(crowdsentinel posture tools install syft); OS packages only")  # fmt: skip
        extravars = {
            "posture_collect_inventory_arches": sorted(name.removeprefix("syft-") for name in inputs),
            "posture_collect_inventory_exclude": list(EXCLUDE),
            "posture_collect_inventory_max_bytes": applications.MAX_INVENTORY_BYTES,
        }
        inputs = {**inputs, "syft-owned.tmpl": applications.OWNED_TEMPLATE}
        outcome, _ = recorded_run(ctx, selection, PLAYBOOK, tuple(hosts), actor, extravars, inputs=inputs)
    folder = ctx.home.runs_dir / outcome.run_id / "collected"
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        shutil.rmtree(folder, ignore_errors=True)
        return Collected(notes={h.name: "inventory: the run touched hosts outside the selection" for h in hosts})
    notes = {r.host: f"inventory: {r.status} ({r.detail})" for r in outcome.hosts if r.status != "ok"}
    return Collected(folder, notes)


@dataclass
class HostApps:
    sbom: bytes | None = None
    components: int = 0
    complete: bool = False
    observations: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def _small(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            return handle.read(STATUS_MAX_BYTES + 1)[:STATUS_MAX_BYTES].decode("ascii", "replace")
    except OSError:
        return ""


def _ownership(folder: Path) -> frozenset[tuple[str, str]]:
    """Which components are inside OS package files. Missing or unreadable: none are left out (a
    duplicate of an OS finding is better than a missed one)."""
    path = folder / applications.OWNED_FILE
    if not path.is_file() or path.is_symlink():
        return frozenset()
    with path.open("rb") as handle:
        return applications.owned(handle.read(OWNED_MAX_BYTES).decode("ascii", "replace"))


def match(binaries: dict[str, Path], scanners: tuple[str, ...], found: applications.AppInventory, sbom: Path,
          host_id: str, home: PostureHome) -> tuple[dict[str, list[dict[str, Any]]], list[str]]:  # fmt: skip
    """Each scanner's application findings for an inventory, and what failed."""
    observed, problems = {}, []
    for tool in scanners:
        try:
            if tool == "trivy":
                report = os_packages.trivy_sbom_report(run_command, binaries[tool], sbom, home)
                observed[tool] = os_packages.trivy_observations(report, host_id, applications.LAYER, found.paths)
            else:
                report = os_packages.grype_report(run_command, binaries[tool], f"sbom:{sbom}", home)
                observed[tool] = os_packages.grype_observations(report, host_id, applications.LAYER, found.paths)
        except (os_packages.ScanError, OSError) as exc:
            problems.append(f"inventory: {tool}: {exc}")
    return observed, problems


def analyse_host(collected: Collected, binaries: dict[str, Path], scanners: tuple[str, ...], host: Host,
                 scratch: Path, home: PostureHome) -> HostApps:  # fmt: skip
    if collected.folder is None or host.name in collected.notes:
        return HostApps(notes=[collected.notes.get(host.name, "")] if collected.notes.get(host.name) else [])
    folder = collected.folder / host.name
    complete, note = applications.status(_small(folder / applications.STATUS_FILE))
    result = HostApps(notes=[note] if note else [])
    inventory = folder / applications.INVENTORY_FILE
    if not inventory.is_file() or inventory.is_symlink():
        result.notes.append("inventory: no inventory came back from the host")
        return result
    try:
        found = applications.read(inventory.read_bytes()[: applications.MAX_INVENTORY_BYTES + 1], _ownership(folder))
    except os_packages.ScanError as exc:
        result.notes.append(f"inventory: {exc}")
        return result
    path = scratch / "applications.cdx.json"
    path.write_bytes(found.sbom)
    result.observations, problems = match(binaries, scanners, found, path, host.host_id, home)
    result.sbom, result.components, result.notes = found.sbom, found.components, result.notes + problems
    result.complete = complete and not problems
    kinds = ", ".join(f"{k} {n}" for k, n in found.kinds.items()) or "none"
    inside = f"; {found.os_owned} inside OS package files, left to the OS package scan" if found.os_owned else ""
    result.notes.append(f"applications: {found.components} components ({kinds}){inside}")
    return result
