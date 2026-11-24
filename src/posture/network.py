"""The `network` layer of `posture scan`: the unauthenticated view of in-scope hosts.

nmap runs on the controller (`-sV --version-light`, TCP connect when not root, `--max-rate` and
every TCP port `-p-`, or `--top-ports` when `all_ports` is false, from posture.yaml `network`)
against exactly the addresses the scope guard admitted
for the selected hosts, and only when the scope allows network scanning (`network_scanning:
allowed: true`): a person decides that in the rules of engagement, not the LLM. No NSE scripts
(`vulners` would send what it found to an outside service). Each run is in the ledger.

Findings (scanner `nmap`, layer `network`): every open port (info, its service as nmap read it)
and clear-text services such as telnet or ftp (scanners/network.py CLEARTEXT). A host nmap saw
up is complete for the ports scanned, so a port closed since is retired.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from src.posture import segments
from src.posture.config.loader import load_posture_config
from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.ledger import append_entry
from src.posture.net import canonical_ip
from src.posture.scanners import network
from src.posture.service import PostureError, ServiceContext, _installed_scope, _new_run_id, ingest_batch

SCANNER = "nmap"
HOST_GROUP = 4  # hosts per nmap run when scanning every port: they share one --max-rate


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "network", "status": status, "detail": detail,
            "findings": {"network": count} if count else {}}  # fmt: skip


def _address(host: Host) -> str | None:
    """The address the scope guard admitted for this host (never a name resolved anew)."""
    target = canonical_ip(host.connect_target or "")
    if target:
        return str(target)
    return next((str(a) for a in (canonical_ip(r) for r in host.resolved_addresses) if a), None)


def _registry(binary: str) -> dict[tuple[str, int], str]:
    """nmap's port registry (nmap-services) from the data folder of the nmap posture runs: NMAPDIR,
    the binary's own share/nmap, then the usual places; empty when none is readable."""
    import os

    folders = [os.environ.get("NMAPDIR") or "", str(Path(binary).resolve().parent.parent / "share" / "nmap"),
               "/usr/share/nmap", "/usr/local/share/nmap"]  # fmt: skip
    for folder in (f for f in folders if f):
        path = Path(folder) / "nmap-services"
        try:
            if not path.is_file():
                continue
            with path.open("rb") as handle:  # read at most the bound, whatever the file does meanwhile
                data = handle.read(network.MAX_REGISTRY_BYTES + 1)
        except OSError:
            continue
        if len(data) <= network.MAX_REGISTRY_BYTES:
            return network.registry(data.decode("utf-8", errors="replace"))
    return {}


def _nmap(binary: str, addresses: list[str], settings: Any) -> bytes:
    ports = ["-p-"] if settings.all_ports else ["--top-ports", str(settings.top_ports)]
    argv = [binary, "-sV", "--version-light", "-Pn", "-n", "--max-rate", str(settings.max_rate), *ports,
            "--host-timeout", f"{settings.host_timeout_seconds}s",
            "-oX", "-", "--", *addresses]  # fmt: skip
    limit = settings.host_timeout_seconds * max(1, len(addresses)) + 60
    try:
        done = subprocess.run(argv, capture_output=True, timeout=min(limit, 4 * 3600), check=False)
    except subprocess.TimeoutExpired as exc:
        raise PostureError("nmap did not finish in time") from exc
    if done.returncode != 0:
        raise PostureError(f"nmap exited {done.returncode}")
    return done.stdout


def _batches(binary: str, addresses: list[str], settings: Any) -> tuple[dict[str, Any], dict[str, str]]:
    """(what nmap found at each address, {address: why its batch failed}). Every port shares one
    `--max-rate` across the hosts nmap scans together, so with every port each batch is HOST_GROUP
    hosts: each can finish inside its host timeout (65535 ports at 300 a second take about 220 s
    alone), and a failed batch fails only its own hosts."""
    size = HOST_GROUP if settings.all_ports else max(1, len(addresses))
    registry = _registry(binary)
    results: dict[str, Any] = {}
    failed: dict[str, str] = {}
    for start in range(0, len(addresses), size):
        batch = addresses[start : start + size]
        try:
            results |= network.parse(_nmap(binary, batch, settings), registry)
        except (PostureError, network.NetworkScanError) as exc:
            failed |= dict.fromkeys(batch, str(exc))
    return results, failed


def _targets(hosts: tuple[Host, ...], config: Any) -> tuple[dict[str, list[Host]], list[dict[str, Any]]]:
    """({address: its hosts} to scan, rows of the hosts a network scan does not reach)."""
    by_address: dict[str, list[Host]] = {}
    rows = []
    for host in hosts:
        address = _address(host)
        behind = segments.jump_segment(host, config.segments)
        if behind is not None:
            rows.append(_row(host, "not_run", f"in segment {behind.name}, reached only through its jump host: "
                                              "network scans do not go through jump hosts"))  # fmt: skip
        elif address is None:
            rows.append(_row(host, "not_run", "no admitted IP address"))
        else:
            by_address.setdefault(address, []).append(host)
    return by_address, rows


def _scanned(
    by_address: dict[str, list[Host]], results: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """(findings, coverage, rows) from what nmap found at each address."""
    findings: list[dict[str, Any]] = []
    coverage, rows = [], []
    for address, group in sorted(by_address.items()):
        seen = results.get(address)
        for host in group:
            if not seen or not seen["up"]:
                rows.append(_row(host, "unreachable", f"{address} did not answer"))
                continue
            found = network.findings(host.host_id, seen["ports"])
            findings += found
            ended = seen.get("timedout") is True  # what it did not reach is not known: nothing is closed
            coverage.append({"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "network",
                             "complete": not ended})  # fmt: skip
            shared = f"; {address} is shared by {len(group)} inventory hosts" if len(group) > 1 else ""
            cut = "; partial: nmap's host timeout ended the scan, nothing it did not reach is closed" if ended else ""
            rows.append(_row(host, "partial" if ended else "scanned",
                             f"{len(seen['ports'])} open ports on {address}{shared}{cut}", len(found)))  # fmt: skip
    return findings, coverage, rows


def scan_network(
    ctx: ServiceContext, _selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the network layer."""
    run_id = _new_run_id(ctx)
    summary = {"run_id": run_id, "playbook": "nmap (controller)", "status": "not_run"}
    scope = _installed_scope(ctx)
    if scope is None or not scope.network_scanning.allowed:
        why = "the scope does not allow network scanning (scope.yaml network_scanning: allowed: true)"
        return summary, None, [_row(h, "not_run", why) for h in hosts], {}
    binary = shutil.which("nmap")
    if binary is None:
        return summary, None, [_row(h, "not_run", "nmap is not installed on the controller") for h in hosts], {}
    config = load_posture_config(ctx.home).config
    by_address, rows = _targets(hosts, config)
    if not by_address:
        return summary, None, rows, {}
    settings = config.network
    detail = {
        "targets": sorted(by_address),
        "max_rate": settings.max_rate,
        "ports": "all" if settings.all_ports else f"top {settings.top_ports}",
        # every port shares one --max-rate: at least 65535 / rate seconds per host, one batch after another
        **({"at_least_minutes": -(-len(by_address) * 65535 // settings.max_rate // 60)} if settings.all_ports else {}),
    }
    append_entry(ctx.home.ledger_file, actor=actor, action="network_scan_started", subject=run_id, detail=detail)
    results, failed = _batches(binary, sorted(by_address), settings)
    rows += [_row(h, "failed", failed[a]) for a, hs in by_address.items() if a in failed for h in hs]
    if len(failed) == len(by_address):
        error = next(iter(failed.values()))
        append_entry(ctx.home.ledger_file, actor=actor, action="network_scan_finished", subject=run_id,
                     detail={"status": "failed", "error": error[:200]})  # fmt: skip
        return {**summary, "status": "failed"}, error, rows, {}
    append_entry(ctx.home.ledger_file, actor=actor, action="network_scan_finished", subject=run_id,
                 detail={"status": "partial" if failed else "successful",
                         "up": sorted(a for a, r in results.items() if r["up"])})  # fmt: skip
    by_address = {a: hs for a, hs in by_address.items() if a not in failed}
    findings, coverage, reached = _scanned(by_address, results)
    rows = [*rows, *reached]
    summary = {**summary, "status": "partial" if failed else "successful"}
    if not coverage:
        return summary, None, rows, {}
    batch = {"batch_version": 1, "run_id": f"{run_id}-nmap", "scanner": {"name": SCANNER, "version": "system"},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    ingested = {SCANNER: _ingest(ctx, batch, f"posture scan {run_id} (nmap)", actor)}
    warning = None
    if settings.nuclei:
        scanned = [(h, a, results[a]["ports"]) for a, group in by_address.items() for h in group
                   if results.get(a, {}).get("up") and results[a]["ports"]]  # fmt: skip
        nuclei_row, warning = _nuclei(ctx, settings, scanned, actor, run_id)
        ingested.update(nuclei_row)
    return summary, warning, rows, ingested


def _ingest(ctx: ServiceContext, batch: dict[str, Any], label: str, actor: str) -> dict[str, Any]:
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), label, actor, sync=False)
        return {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    except PostureError as exc:
        return {"status": "failed", "counts": {}, "warning": str(exc)}


def _nuclei(ctx: ServiceContext, settings: Any, scanned: list, actor: str, run_id: str) -> tuple[dict, str | None]:
    """Nuclei on the services nmap found up (scanners/nuclei.py); ({"nuclei": ingest}, warning)."""
    from src.posture.scanners import nuclei
    from src.posture.service import _tool_store, content_store

    if not scanned:
        return {}, None
    by_address: dict[str, list[Host]] = {}
    lines = []
    for host, address, ports in scanned:
        by_address.setdefault(address, []).append(host)
        lines += nuclei.targets(address, ports)
    unique = sorted(set(lines))
    detail = {"targets": unique[:200], "target_count": len(unique), "rate_limit": settings.nuclei_rate_limit,
              "severities": list(settings.nuclei_severities), "profile": settings.nuclei_profile,
              "excluded_tags": nuclei.excluded_tags(settings)}  # fmt: skip
    append_entry(ctx.home.ledger_file, actor=actor, action="nuclei_scan_started", subject=run_id, detail=detail)
    try:
        with tempfile.TemporaryDirectory(prefix="posture-nuclei-") as scratch:
            work = Path(scratch)
            templates = content_store(ctx).materialize("nuclei-templates", ensure_private_dir(work / "content"))
            tools, _ = _tool_store(ctx)
            binary = tools.materialize("nuclei", ensure_private_dir(work / "bin"))
            (work / "targets.txt").write_text("\n".join(unique) + "\n")
            ignored_tags, ignored_files = nuclei.pack_ignores(templates)
            exclude_list = work / "exclude-templates.txt" if ignored_files else None
            if exclude_list is not None:
                exclude_list.write_text("\n".join(str(path) for path in ignored_files) + "\n")
            command = nuclei.argv(str(binary), templates, work / "targets.txt", work / "results.jsonl", settings,
                                  exclude_list)  # fmt: skip
            nuclei.run(command, work, settings.nuclei_timeout_seconds)
            results, truncated = nuclei.parse(work / "results.jsonl")
    except (PostureError, OSError, nuclei.NucleiError) as exc:
        append_entry(ctx.home.ledger_file, actor=actor, action="nuclei_scan_finished", subject=run_id,
                     detail={"status": "failed", "error": str(exc)[:300]})  # fmt: skip
        return {"nuclei": {"status": "failed", "counts": {}, "warning": str(exc)}}, f"nuclei: {exc}"
    append_entry(ctx.home.ledger_file, actor=actor, action="nuclei_scan_finished", subject=run_id,
                 detail={"status": "successful", "results": len(results), "truncated": truncated,
                         "pack_ignored_tags": ignored_tags, "pack_ignored_templates": len(ignored_files)})  # fmt: skip
    findings, coverage = [], []
    for address, hosts in by_address.items():  # results for an address nuclei was not given are dropped
        for host in hosts:
            findings += nuclei.findings(host.host_id, [r for r in results if r["address"] == address])
            # partial: a template that matched before and not now is not evidence of a fix (scanners/nuclei.py)
            coverage.append(
                {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "network", "complete": False}
            )
    batch = {"batch_version": 1, "run_id": f"{run_id}-nuclei", "scanner": {"name": "nuclei", "version": tools.version("nuclei")},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    warning = "nuclei output was cut at its size limit: some results were not read" if truncated else None
    return {"nuclei": _ingest(ctx, batch, f"posture scan {run_id} (nuclei)", actor)}, warning
