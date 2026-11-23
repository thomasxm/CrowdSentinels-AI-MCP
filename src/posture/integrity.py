"""The integrity and hardening layers of `posture scan`.

collect_integrity.yml runs fixed read-only commands on the hosts a scan selected (same selection,
scope pin, ledger and run record as the OS package layer); src/posture/scanners/integrity.py turns
their output into findings, ingested as one batch from the scanner `posture-integrity`. A host
where a collector did not report is covered partially, so nothing is retired on its account.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from src.posture import package_modes
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import Filters, FindingsStore
from src.posture.inventory.models import Host
from src.posture.scanners import integrity, package_truth, provenance
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch
from src.version import __version__

PLAYBOOK = "collect_integrity.yml"
LOOKUP_PLAYBOOK = "collect_provenance.yml"  # the autostart check's second step: exactly the paths it needs
SCANNER = "posture-integrity"
COLLECT_TIMEOUT = 480  # seconds per command (find over a large root, rpm -Va); below the run's idle timeout
LAYERS = (integrity.INTEGRITY, integrity.HARDENING)


def _held(ctx: ServiceContext, host: Host) -> set[str]:
    """Paths of the host's active integrity and hardening findings (what a scan must not retire
    without having been able to look)."""
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return set()
    tenant = load_posture_config(ctx.home).config.tenant
    page = store.query(tenant, Filters(hosts=(host.host_id,), layers=LAYERS, limit=500))
    return {str((f.get("package") or {}).get("path") or "") for f in page["findings"]} - {""}


def _references(ctx: ServiceContext, outputs: dict[str, Any]) -> tuple[dict[str, dict[str, int] | None], list[str]]:
    """({package: {path: mode} or None}, notes) for the packages owning a flagged file on a dpkg host."""
    if str((outputs.get("package_manager") or {}).get("msg") or "").strip() != "dpkg":
        return {}, []
    wanted = package_truth.flagged(outputs)
    if not wanted:
        return {}, []
    sources = load_posture_config(ctx.home).config.data_sources
    if not sources.package_downloads:
        return dict.fromkeys(wanted), ["package modes: downloads are turned off (data_sources.package_downloads)"]
    distro, facts = package_modes.parse_facts(str((outputs.get("owners") or {}).get("stdout") or "").splitlines())
    archives = list(sources.package_archives)  # never the host's own sources: a host names no address
    deadline = time.monotonic() + package_modes.HOST_SECONDS
    found: dict[str, dict[str, int] | None] = {}
    errors: dict[str, str] = {}
    for count, (package, paths) in enumerate(sorted(wanted.items())):
        if package not in facts or count >= package_modes.MAX_PACKAGES_PER_HOST:
            found[package] = None
            errors[package] = (
                "the host gave no version for it" if package not in facts else "more packages than posture reads"
            )
            continue
        try:
            found[package] = package_modes.modes(ctx.home, facts[package], distro, archives, paths,
                                                 sources.feeds.ca_bundle, deadline)  # fmt: skip
        except package_modes.PackageError as exc:
            found[package], errors[package] = None, str(exc)
        except Exception as exc:  # noqa: BLE001 - one package never stops the scan
            found[package], errors[package] = None, f"could not be read ({type(exc).__name__})"
    return found, package_modes.summary(errors)


def _lookups(
    ctx: ServiceContext,
    selection: Any,
    hosts: list[Host],
    wanted: dict[str, list[str]],
    actor: str,
    warning: str | None,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """({host: {"lookup": output}}, warning): the second step of the autostart check, for every host
    whose collection names paths to look up (each host's list goes as one of the run's inputs)."""
    wanted = {name: lines for name, lines in wanted.items() if 0 < len(lines) <= provenance.MAX_LOOKUPS}
    if not wanted:
        return {}, warning
    files = {name: f"lookup-{n}.txt" for n, name in enumerate(sorted(wanted))}
    # surrogateescape: a name the host sent in another encoding goes back as the same bytes
    inputs = {
        files[name]: ("\n".join(lines) + "\n").encode("utf-8", "surrogateescape") for name, lines in wanted.items()
    }
    extravars = {"posture_collect_timeout": COLLECT_TIMEOUT, "posture_collect_lookup": files}
    chosen = tuple(h for h in hosts if h.name in wanted)
    run, second = _recorded_run(ctx, selection, LOOKUP_PLAYBOOK, chosen, actor, extravars, inputs=inputs)
    if run.status == "scope_violation" or run.unexpected_hosts:
        return {}, "the lookup run touched hosts outside the selection: nothing it collected is used"
    found = {
        h.name: {"lookup": run.outputs[h.name]["lookup"]} for h in chosen if "lookup" in run.outputs.get(h.name, {})
    }
    return found, "; ".join(filter(None, [warning, second])) or None


_HOST_ERRORS = (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, ArithmeticError)
logger = logging.getLogger("crowdsentinel-posture.integrity")  # posture's own log, as the server's


def _row(host: Host, found: list[dict[str, Any]], missing: list[str], notes: list[str] | None = None) -> dict[str, Any]:
    counts = {layer: sum(1 for f in found if f["layer"] == layer) for layer in LAYERS}
    detail = f"covered partially, nothing retired: {'; '.join(missing)}" if missing else None
    if notes:
        detail = "; ".join(filter(None, [detail, *notes]))
    return {
        "host": host.name,
        "layer": "integrity",
        "status": "partial" if missing else "scanned",
        "detail": detail,
        "findings": counts,
    }


def scan_integrity(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the integrity and hardening layers."""
    extravars = {"posture_collect_timeout": COLLECT_TIMEOUT, "posture_collect_max_paths": integrity.MAX_PATHS}
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars)
    rows = [{**r.to_dict(), "layer": "integrity"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    reached = {r.host for r in outcome.hosts if r.status == "ok"}
    # only each host's request lines are kept: judging builds its plan again, one host at a time
    wanted = {h.name: provenance.requests(outcome.outputs.get(h.name, {})) for h in hosts if h.name in reached}
    looked_up, warning = _lookups(ctx, selection, [h for h in hosts if h.name in reached], wanted, actor, warning)
    findings, coverage = [], []
    for host in hosts:
        if host.name not in reached:
            continue
        outputs = {**outcome.outputs.get(host.name, {}), **looked_up.get(host.name, {})}
        try:  # one host's answer, however odd, fails that host only: nothing of it is used or retired
            found, missing = integrity.observations(host.host_id, outputs, _held(ctx, host))
            references, notes = _references(ctx, outputs)
            autostart, autostart_gaps = provenance.judge(host.host_id, outputs)
            found += package_truth.findings(host.host_id, outputs, references) + autostart
            missing += package_truth.gaps(outputs) + autostart_gaps
        except PostureError:
            raise  # posture's own (a configuration it cannot read): said once, not as every host's
        except _HOST_ERRORS as exc:
            logger.exception("integrity: the answer of %s could not be judged", host.name)
            rows.append({"host": host.name, "layer": "integrity", "status": "failed",
                         "detail": f"its answer could not be judged ({type(exc).__name__})", "findings": {}})  # fmt: skip
            continue
        findings += found
        coverage += [
            {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": layer, "complete": not missing}
            for layer in LAYERS
        ]
        rows.append(_row(host, found, missing, notes))
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {
        "batch_version": 1,
        "run_id": f"{outcome.run_id}-integrity",
        "scanner": {"name": SCANNER, "version": __version__},
        "observed_at": ctx.now().isoformat(),
        "coverage": coverage,
        "findings": findings,
    }
    content = json.dumps(batch, sort_keys=True).encode()
    try:
        row = ingest_batch(ctx, content, f"posture scan {outcome.run_id} (integrity)", actor, sync=False)
        ingested = {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    except PostureError as exc:
        ingested = {"status": "failed", "counts": {}, "warning": str(exc)}
    return outcome.summary(), warning, rows, {SCANNER: ingested}
