"""The `kernel` layer of `posture scan`: kernel hardening (plan §6.3), read-only on the host.

collect_kernel.yml (scan identity) reads the kernel's release, command line, version, the sysctl
values that identity can read and the build configuration; the pinned kernel-hardening-checker
judges them on the controller (src/posture/scanners/kernel.py). Findings come from the scanner
`kernel-hardening-checker`, layer `hardening`.

What a host sends is bounded here, not by the checker: the build configuration is read with
O_NOFOLLOW up to MAX_CONFIG_BYTES and, when compressed, decompressed by posture up to
MAX_CONFIG_TEXT (the checker would read a .gz without limit); the checker gets plain text only.
Coverage is complete only when everything was read: the build configuration arrived through a
fetch that succeeded, the command line is non-empty, and `sysctl -a` exited 0, was not cut, and
includes root-only values (`kernel.cad_pid`, the checker's own test): a non-root scan misses some
sysctls, so its "not found" is not a fix. Otherwise the host is partial and nothing is retired.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import os
import shutil
import stat
import tempfile
import zlib
from pathlib import Path
from typing import Any

from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.scanners import kernel
from src.posture.service import PostureError, ServiceContext, _recorded_run, content_store, ingest_batch

PLAYBOOK = "collect_kernel.yml"
SCANNER = "kernel-hardening-checker"
MAX_CONFIG_BYTES = 4 << 20  # as fetched (compressed or not)
MAX_CONFIG_TEXT = 8 << 20  # decompressed; real configurations are a few hundred KiB
MAX_CMDLINE_BYTES = 64 << 10
ROOT_ONLY_SYSCTL = "kernel.cad_pid"


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "kernel", "status": status, "detail": detail,
            "findings": {"hardening": count} if count else {}}  # fmt: skip


def _slurped(outputs: dict[str, Any], name: str) -> bytes:
    try:
        return base64.b64decode(str((outputs.get(name) or {}).get("content") or ""), validate=True)
    except ValueError:
        return b""


def _read_capped(path: Path, limit: int) -> bytes | None:
    """A regular file's bytes, not following links, or None when absent, special or over `limit`."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        data = handle.read(limit + 1)
    return data if len(data) <= limit else None


def _kconfig(collected: Path, host: Host, outputs: dict[str, Any]) -> bytes | None:
    """The build configuration as plain text, only from a fetch that ran and succeeded."""
    fetch = outputs.get("fetch")
    if not fetch or fetch.get("failed") or fetch.get("skipped"):
        return None
    for name in ("kconfig", "kconfig.gz"):
        data = _read_capped(collected / host.name / name, MAX_CONFIG_BYTES)
        if data is None:
            continue
        if not name.endswith(".gz"):
            return data
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
                text = compressed.read(MAX_CONFIG_TEXT + 1)
        except (OSError, EOFError, zlib.error):
            return None
        return text if len(text) <= MAX_CONFIG_TEXT else None
    return None


def _complete(outputs: dict[str, Any], sysctl: str, kconfig: bytes | None, cmdline: bytes) -> tuple[bool, str]:
    collected = outputs.get("sysctl") or {}
    if kconfig is None:
        return False, "no kernel build configuration readable: sysctl checks only"
    if collected.get("rc") != 0 or collected.get("truncated"):
        return False, "sysctl -a did not finish or was cut"
    if not any(line.startswith(ROOT_ONLY_SYSCTL) for line in sysctl.splitlines()):
        return False, "the scan identity cannot read every sysctl (not root)"
    if not cmdline.strip():
        return False, "the kernel command line was not read"
    return True, ""


def _check(root: Path, host: Host, outputs: dict[str, Any], collected: Path) -> tuple[dict, list, dict | None]:
    sysctl = str((outputs.get("sysctl") or {}).get("stdout") or "")
    if not sysctl.strip():
        return _row(host, "failed", "no sysctl values could be read"), [], None
    cmdline = _slurped(outputs, "cmdline")[:MAX_CMDLINE_BYTES]
    kconfig = _kconfig(collected, host, outputs)
    with tempfile.TemporaryDirectory(prefix="posture-khc-") as scratch:
        work = Path(scratch)
        (work / "sysctl.txt").write_text(sysctl, encoding="utf-8", errors="replace")
        (work / "cmdline").write_bytes(cmdline)
        if kconfig is not None:
            (work / "kconfig").write_bytes(kconfig)
        try:
            checks = kernel.run_checker(root, work / "sysctl.txt", work / "kconfig" if kconfig is not None else None,
                                        work / "cmdline" if cmdline.strip() else None, work)  # fmt: skip
        except kernel.KernelCheckError as exc:
            return _row(host, "failed", str(exc)), [], None
    found, counts = kernel.findings(host.host_id, checks, cmdline_read=bool(cmdline.strip()))
    complete, why = _complete(outputs, sysctl, kconfig, cmdline)
    note = f"; partial: {why}" if why else ""
    detail = f"{counts['fail']} failed, {counts['ok']} ok, {counts['not_found']} not found{note}"
    coverage = {
        "host_id": host.host_id,
        "host_name": host.fqdn or host.name,
        "layer": "hardening",
        "complete": complete,
    }
    return _row(host, "scanned" if complete else "partial", detail, len(found)), found, coverage


def scan_kernel(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the kernel layer."""
    try:
        content_store(ctx).archive_bytes("kernel-hardening-checker")  # installed and intact, before any host is read
    except PostureError as exc:
        return {"status": "not_run"}, None, [_row(h, "not_run", str(exc)) for h in hosts], {}
    outcome, warning = _recorded_run(
        ctx, selection, PLAYBOOK, hosts, actor, {"posture_collect_max_bytes": MAX_CONFIG_BYTES}
    )
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    rows = [{**r.to_dict(), "layer": "kernel"} for r in outcome.hosts if r.status != "ok"]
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
            with tempfile.TemporaryDirectory(prefix="posture-khc-pack-") as scratch:
                root = content_store(ctx).materialize(SCANNER, ensure_private_dir(Path(scratch) / "c"))
                for host in reached:
                    row, found, covered = _check(root, host, outcome.outputs.get(host.name, {}), collected)
                    rows.append(row)
                    findings += found
                    coverage += [covered] if covered else []
        except (PostureError, OSError) as exc:  # nothing is ingested: every reached host says so
            names = {h.name for h in reached}
            rows = [r for r in rows if r["host"] not in names] + [
                _row(h, "failed", f"{SCANNER}: {exc}") for h in reached
            ]
            return outcome.summary(), f"{SCANNER}: {exc}", rows, {}
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-khc", "scanner": {"name": SCANNER, "version": content_store(ctx).version(SCANNER)},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(
            ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (khc)", actor, sync=False
        )
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested
