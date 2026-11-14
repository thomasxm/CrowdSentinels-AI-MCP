"""The `binaries` layer of `posture scan`: binary hardening (plan §6.3), read-only on the host.

collect_checksec.yml (scan identity) fetches the executables of running services and the
setuid/setgid files (numbered, size-capped, at most MAX_FILES and MAX_HOST_BYTES in all); posture's
pinned checksec parses them on the controller (src/posture/scanners/checksec.py). Scanner
`checksec`, layer `hardening`. Coverage is complete only when the listings ran cleanly and every
candidate posture derives from them itself (not the playbook's word) arrived through a fetch that
succeeded, at the size the host listed; otherwise partial, so nothing unseen is retired (a file the
scan identity can no longer read keeps its finding).
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.scanners import checksec
from src.posture.service import PostureError, ServiceContext, _recorded_run, _tool_store, ingest_batch

PLAYBOOK = "collect_checksec.yml"
SCANNER = "checksec"
MAX_FILE_BYTES = 64 << 20
MAX_FILES = 200
MAX_HOST_BYTES = 1 << 30  # the playbook keeps a host's files within this; the runner stops a run beyond it
NO_SYSTEMD = ("not been booted with systemd", "No such file or directory")


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "binaries", "status": status, "detail": detail,
            "findings": {"hardening": count} if count else {}}  # fmt: skip


def _manifest(outputs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    results = (outputs.get("files") or {}).get("results") or []
    return checksec.manifest([str(r.get("msg") or "") for r in results if isinstance(r, dict)])


def _fetched(outputs: dict[str, Any]) -> set[str]:
    """Indexes whose fetch ran and did not fail (loop order is the manifest's order)."""
    results = (outputs.get("fetched") or {}).get("results") or []
    return {
        str(i) for i, r in enumerate(results) if isinstance(r, dict) and not r.get("failed") and not r.get("skipped")
    }


def _listing_gaps(outputs: dict[str, Any]) -> list[str]:
    """Why the listings themselves are not the whole picture (a host without systemd has no services)."""
    gaps = []
    units = outputs.get("units") or {}
    no_systemd = any(marker in f"{units.get('stderr')} {units.get('msg')}" for marker in NO_SYSTEMD)
    if units.get("rc") != 0 and not no_systemd:
        gaps.append("the running services could not be listed")
    if (outputs.get("exec") or {}).get("rc") not in (0, None):
        gaps.append("the services' executables could not be read")
    if (outputs.get("setid") or {}).get("rc") != 0:
        gaps.append("the setuid/setgid search did not finish cleanly")
    if any((outputs.get(name) or {}).get("truncated") for name in ("units", "exec", "setid")):
        gaps.append("a listing was cut")
    return gaps


def _arrived(outputs: dict[str, Any], files: dict[str, dict[str, Any]], folder: Path) -> dict[str, dict[str, Any]]:
    fetched, arrived = _fetched(outputs), {}
    for index, meta in files.items():
        path = folder / index
        if (
            index in fetched
            and path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == meta["size"] <= MAX_FILE_BYTES
        ):
            arrived[index] = meta
    return arrived


def _stage(folder: Path, arrived: dict[str, dict[str, Any]], inputs: Path) -> None:
    for index in arrived:
        try:
            os.link(folder / index, inputs / index)  # same filesystem: no copy of up to MAX_HOST_BYTES
        except OSError:
            shutil.copyfile(folder / index, inputs / index)


def _judge(binary: Path, host: Host, outputs: dict[str, Any], collected: Path) -> tuple[dict, list, dict | None]:
    files, folder = _manifest(outputs), collected / host.name / "files"
    arrived = _arrived(outputs, files, folder)
    expected = checksec.candidates(str((outputs.get("exec") or {}).get("stdout") or ""),
                                   str((outputs.get("setid") or {}).get("stdout") or ""))  # fmt: skip
    missing = set(expected) - {meta["path"] for meta in arrived.values()}
    gaps = _listing_gaps(outputs) + ([f"{len(missing)} of {len(expected)} files not checked"] if missing else [])
    found: list[dict[str, Any]] = []
    if arrived:
        with tempfile.TemporaryDirectory(prefix="posture-checksec-", dir=collected) as scratch:
            work = Path(scratch)
            inputs = ensure_private_dir(work / "files")
            _stage(folder, arrived, inputs)
            try:
                results = checksec.run_checksec(str(binary), inputs, work)
            except checksec.ChecksecError as exc:
                return _row(host, "failed", str(exc)), [], None
        found = checksec.findings(host.host_id, results, arrived)
    elif expected and not files:
        return _row(host, "failed", f"{len(expected)} files listed, none could be fetched"), [], None
    setid = sum(1 for meta in arrived.values() if meta["setid"])
    note = f"; partial: {'; '.join(gaps)}" if gaps else ""
    detail = f"{len(arrived)} binaries checked ({setid} setuid/setgid), {len(found)} missing mitigations{note}"
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "hardening",
                "complete": not gaps}  # fmt: skip
    return _row(host, "partial" if gaps else "scanned", detail, len(found)), found, coverage


def scan_binaries(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the binaries layer."""
    tools, _ = _tool_store(ctx)
    extravars = {"posture_collect_max_bytes": MAX_FILE_BYTES, "posture_collect_max_files": MAX_FILES,
                 "posture_collect_budget_bytes": MAX_HOST_BYTES}  # fmt: skip
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars)
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    rows = [{**r.to_dict(), "layer": "binaries"} for r in outcome.hosts if r.status != "ok"]
    try:
        if outcome.status == "scope_violation" or outcome.unexpected_hosts:
            return (
                outcome.summary(),
                "the run touched hosts outside the selection: nothing it collected is used",
                rows,
                {},
            )
        findings, coverage = [], []
        reached = [h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}]
        try:
            with tempfile.TemporaryDirectory(prefix="posture-checksec-bin-") as scratch:
                binary = tools.materialize("checksec", ensure_private_dir(Path(scratch) / "bin"))
                for host in reached:
                    row, found, covered = _judge(binary, host, outcome.outputs.get(host.name, {}), collected)
                    rows.append(row)
                    findings += found
                    coverage += [covered] if covered else []
        except (PostureError, OSError) as exc:  # nothing is ingested: every reached host says so
            names = {h.name for h in reached}
            rows = [r for r in rows if r["host"] not in names] + [
                _row(h, "failed", f"checksec: {exc}") for h in reached
            ]
            return outcome.summary(), f"checksec: {exc}", rows, {}
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-checksec",
             "scanner": {"name": SCANNER, "version": tools.version("checksec")},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (checksec)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested
