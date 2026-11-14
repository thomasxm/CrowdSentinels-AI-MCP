"""The `network` layer of `posture scan`: the unauthenticated view of in-scope hosts (plan §6.8).

nmap runs on the controller (`-sV --version-light`, TCP connect when not root, `--max-rate` and
`--top-ports` from posture.yaml `network`) against exactly the addresses the scope guard admitted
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
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.inventory.models import Host
from src.posture.ledger import append_entry
from src.posture.net import canonical_ip
from src.posture.scanners import network
from src.posture.service import PostureError, ServiceContext, _installed_scope, _new_run_id, ingest_batch

SCANNER = "nmap"


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "network", "status": status, "detail": detail,
            "findings": {"network": count} if count else {}}  # fmt: skip


def _address(host: Host) -> str | None:
    """The address the scope guard admitted for this host (never a name resolved anew)."""
    target = canonical_ip(host.connect_target or "")
    if target:
        return str(target)
    return next((str(a) for a in (canonical_ip(r) for r in host.resolved_addresses) if a), None)


def _nmap(binary: str, addresses: list[str], settings: Any) -> bytes:
    argv = [binary, "-sV", "--version-light", "-Pn", "-n", "--max-rate", str(settings.max_rate),
            "--top-ports", str(settings.top_ports), "--host-timeout", f"{settings.host_timeout_seconds}s",
            "-oX", "-", "--", *addresses]  # fmt: skip
    limit = settings.host_timeout_seconds * max(1, len(addresses)) + 60
    try:
        done = subprocess.run(argv, capture_output=True, timeout=min(limit, 4 * 3600), check=False)  # noqa: S603
    except subprocess.TimeoutExpired as exc:
        raise PostureError("nmap did not finish in time") from exc
    if done.returncode != 0:
        raise PostureError(f"nmap exited {done.returncode}")
    return done.stdout


def scan_network(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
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
    by_address: dict[str, list[Host]] = {}
    rows = []
    for host in hosts:
        address = _address(host)
        if address is None:
            rows.append(_row(host, "not_run", "no admitted IP address"))
        else:
            by_address.setdefault(address, []).append(host)
    if not by_address:
        return summary, None, rows, {}
    settings = load_posture_config(ctx.home).config.network
    detail = {"targets": sorted(by_address), "max_rate": settings.max_rate, "top_ports": settings.top_ports}
    append_entry(ctx.home.ledger_file, actor=actor, action="network_scan_started", subject=run_id, detail=detail)
    try:
        results = network.parse(_nmap(binary, sorted(by_address), settings))
    except (PostureError, network.NetworkScanError) as exc:
        append_entry(ctx.home.ledger_file, actor=actor, action="network_scan_finished", subject=run_id,
                     detail={"status": "failed", "error": str(exc)[:200]})  # fmt: skip
        return (
            {**summary, "status": "failed"},
            str(exc),
            rows + [_row(h, "failed", str(exc)) for hs in by_address.values() for h in hs],
            {},
        )
    append_entry(ctx.home.ledger_file, actor=actor, action="network_scan_finished", subject=run_id,
                 detail={"status": "successful", "up": sorted(a for a, r in results.items() if r["up"])})  # fmt: skip
    findings, coverage = [], []
    for address, group in sorted(by_address.items()):
        seen = results.get(address)
        for host in group:
            if not seen or not seen["up"]:
                rows.append(_row(host, "unreachable", f"{address} did not answer"))
                continue
            found = network.findings(host.host_id, seen["ports"])
            findings += found
            coverage.append(
                {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "network", "complete": True}
            )
            shared = f"; {address} is shared by {len(group)} inventory hosts" if len(group) > 1 else ""
            rows.append(_row(host, "scanned", f"{len(seen['ports'])} open ports on {address}{shared}", len(found)))
    summary = {**summary, "status": "successful"}
    if not coverage:
        return summary, None, rows, {}
    batch = {"batch_version": 1, "run_id": f"{run_id}-nmap", "scanner": {"name": SCANNER, "version": "system"},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(
            ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} (nmap)", actor, sync=False
        )
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return summary, None, rows, ingested
