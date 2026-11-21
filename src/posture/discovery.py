"""`posture network discover`: hosts that answer on in-scope networks but are in no inventory
("discovery cross-check vs inventory: unknown hosts => inventory gap finding, not
auto-scan").

An nmap ping sweep (`-sn`, `--max-rate`) of `network.discovery_cidrs`, each of which must lie
inside the scope's include CIDRs (at most a /20, or /116 for IPv6), with the scope's excluded
CIDRs passed to nmap's `--exclude`, and only when the scope allows network scanning. Addresses
that answer and belong to no inventory host (admitted or refused) become findings (layer network,
rule network.inventory_gap, host `ip:<address>`); nothing else is done to them. A gap that no
longer answers in a later sweep of its network is retired.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
from typing import Any

from src.posture import segments
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters, FindingsStore
from src.posture.ledger import append_entry
from src.posture.net import canonical_ip
from src.posture.scanners import network
from src.posture.service import PostureError, ServiceContext, _installed_scope, _new_run_id, _select, ingest_batch

SCANNER = "nmap-discovery"
RULE = "network.inventory_gap"
MAX_PREFIX = {4: 20, 6: 116}  # the largest network one sweep covers


def _networks(scope: Any, wanted: tuple[str, ...]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    include = [ipaddress.ip_network(c, strict=False) for c in scope.include.cidrs]
    found = []
    for text in wanted:
        net = ipaddress.ip_network(text, strict=False)
        if net.prefixlen < MAX_PREFIX[net.version]:
            raise PostureError(f"{net} is larger than a /{MAX_PREFIX[net.version]}: split it")
        if not any(net.version == inc.version and net.subnet_of(inc) for inc in include):  # type: ignore[arg-type]
            raise PostureError(f"{net} is not inside the scope's include CIDRs: refused")
        found.append(net)
    return found


def _known(ctx: ServiceContext) -> set[str]:
    """Every address any inventory host has, admitted by the scope or not."""
    result = _select(ctx, "all").result
    known = set()
    for entry in [*result.admitted, *result.refused]:
        host = entry.host
        for value in (host.connect_target, *host.addresses, *host.resolved_addresses):
            if address := canonical_ip(value or ""):
                known.add(str(address))
    return known


def _sweep(nets: list, excluded: tuple[str, ...], rate: int) -> bytes:
    binary = shutil.which("nmap")
    if binary is None:
        raise PostureError("nmap is not installed on the controller")
    argv = [binary, "-sn", "-n", "--max-rate", str(rate), "-oX", "-"]
    argv += ["--exclude", ",".join(excluded)] if excluded else []
    argv += ["--", *(str(n) for n in nets)]
    try:
        done = subprocess.run(argv, capture_output=True, timeout=3600, check=False)  # noqa: S603 - fixed argv
    except subprocess.TimeoutExpired as exc:
        raise PostureError("nmap did not finish in time") from exc
    if done.returncode != 0:
        raise PostureError(f"nmap exited {done.returncode}")
    return done.stdout


def _previous_gaps(ctx: ServiceContext, tenant: str, nets: list) -> list[str]:
    """Addresses of open gap findings inside the swept networks (so a gap that went away retires)."""
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return []
    page = store.query(tenant, Filters(layers=("network",), scanner=SCANNER, states=ACTIVE_STATES, limit=500))
    addresses = []
    for finding in page["findings"]:
        host_id = str((finding.get("host") or {}).get("id") or "")
        address = canonical_ip(host_id.removeprefix("ip:"))
        if address and any(ipaddress.ip_address(address) in net for net in nets):
            addresses.append(str(address))
    return addresses


def discover(ctx: ServiceContext, actor: str) -> dict[str, Any]:
    config = load_posture_config(ctx.home).config
    scope = _installed_scope(ctx)
    if scope is None or not scope.network_scanning.allowed:
        raise PostureError("the scope does not allow network scanning (scope.yaml network_scanning: allowed: true)")
    if not config.network.discovery_cidrs:
        raise PostureError("no network.discovery_cidrs in posture.yaml: nothing to sweep")
    nets = _networks(scope, config.network.discovery_cidrs)
    for name, behind in segments.jump_networks(config.segments):
        hit = next((n for n in nets if n.version == behind.version and n.overlaps(behind)), None)  # type: ignore[arg-type]
        if hit is not None:
            raise PostureError(f"discovery network {hit} overlaps segment {name} ({behind}), reached only through a "
                               "jump host: a sweep from here cannot see it, and would retire its gaps wrongly")  # fmt: skip
    run_id = _new_run_id(ctx)
    detail = {
        "networks": [str(n) for n in nets],
        "excluded": list(scope.exclude.cidrs),
        "max_rate": config.network.max_rate,
    }
    append_entry(ctx.home.ledger_file, actor=actor, action="network_discovery_started", subject=run_id, detail=detail)
    try:
        answered = {
            a for a, r in network.parse(_sweep(nets, scope.exclude.cidrs, config.network.max_rate)).items() if r["up"]
        }
    except (PostureError, network.NetworkScanError) as exc:
        append_entry(ctx.home.ledger_file, actor=actor, action="network_discovery_finished", subject=run_id,
                     detail={"status": "failed", "error": str(exc)[:200]})  # fmt: skip
        raise PostureError(f"discovery failed: {exc}") from exc
    known = _known(ctx)
    gaps = sorted(answered - known, key=ipaddress.ip_address)
    append_entry(ctx.home.ledger_file, actor=actor, action="network_discovery_finished", subject=run_id,
                 detail={"status": "successful", "answered": len(answered), "gaps": gaps[:200]})  # fmt: skip
    findings = [{"host_id": f"ip:{a}", "layer": "network", "confidence": "medium",
                 "rule": {"id": RULE, "name": "Host in no inventory", "ruleset": "posture", "severity": "low"},
                 "title": f"{a} answers on an in-scope network but is in no inventory: not assessed (add it to an inventory)"}
                for a in gaps]  # fmt: skip
    covered = sorted(set(gaps) | set(_previous_gaps(ctx, config.tenant, nets)))
    coverage = [{"host_id": f"ip:{a}", "host_name": a, "layer": "network", "complete": True} for a in covered]
    result = {"run_id": run_id, "networks": [str(n) for n in nets], "answered": len(answered),
              "known": len(answered & known), "gaps": gaps}  # fmt: skip
    if not coverage:
        return {**result, "ingested": {}}
    batch = {"batch_version": 1, "run_id": f"{run_id}-discovery", "scanner": {"name": SCANNER, "version": "system"},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    row = ingest_batch(
        ctx, json.dumps(batch, sort_keys=True).encode(), f"network discovery {run_id}", actor, sync=False
    )
    return {**result, "ingested": {SCANNER: {"status": row["status"], "counts": row["counts"]}}}
