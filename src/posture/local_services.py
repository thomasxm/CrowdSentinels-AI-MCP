"""The `services` layer of `posture scan`: posture's pinned Nuclei, its no-login network checks only,
run on each host against the host's own listening sockets, from the host itself.

collect_services.yml lists the host's listening TCP sockets (`ss`), copies the pinned, hash-verified
Nuclei and only the selected templates into a private temporary directory on the host (HOME pointed
there as well, so Nuclei writes nothing anywhere else), runs them against those sockets (an address
bound to every interface is checked on the loopback) and fetches the results; the directory is
removed whatever happens. No traffic leaves the host: every target is one of its own addresses, so
this is not network scanning and needs no scope permission for it.

The checks: the templates release's network checks for services that answer with no login (tag
`unauth`), minus CVE templates, enumeration and detection, and everything the network layer never
runs (scanners/nuclei.py: excluded types and tags, payload tags). Opt-in: the layer runs only when
it is asked for. The pinned Nuclei is a linux/amd64 binary: another host is reported not run.

Findings: layer `hardening`, rule `nuclei-local.<template>`. Coverage is partial, as for the network
layer: a check that matched before and not now is not evidence of a fix.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import tarfile
import tempfile
from pathlib import Path
from typing import Any

import yaml

from src.posture.config.loader import load_posture_config
from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.regular import SAFE_READ, fdopen_regular
from src.posture.scanners import nuclei
from src.posture.service import PostureError, ServiceContext, _recorded_run, _tool_store, content_store, ingest_batch

PLAYBOOK = "collect_services.yml"
SCANNER = "nuclei-local"
LAYER = "hardening"
ARCH = "x86_64"  # the pinned Nuclei's
SKIPPED_FOLDERS = ("cves", "enumeration", "detection")  # exploits, account guessing, version banners
TMP = "@TMP@"  # the host's temporary directory, filled in by the playbook
MAX_TEMPLATE_BYTES = 256 << 10


def _tags(template: dict[str, Any]) -> set[str]:
    raw = (template.get("info") or {}).get("tags") or ""
    items = raw if isinstance(raw, list) else str(raw).split(",")
    return {str(t).strip().lower() for t in items if str(t).strip()}


def select_templates(root: Path) -> list[Path]:
    """The release's no-login network checks posture runs locally (paths under `root`)."""
    ignored_tags, ignored_files = nuclei.pack_ignores(root)
    ignored = {p.resolve() for p in ignored_files}
    never = set(nuclei.EXCLUDED_TAGS) | set(nuclei.PAYLOAD_TAGS) | {str(t).lower() for t in ignored_tags}
    chosen = []
    for path in sorted((root / "network").rglob("*.yaml")):
        relative = path.relative_to(root / "network").parts
        if relative[0] in SKIPPED_FOLDERS or path.resolve() in ignored or path.stat().st_size > MAX_TEMPLATE_BYTES:
            continue
        try:
            template = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if not isinstance(template, dict) or any(kind in template for kind in nuclei.EXCLUDED_TYPES):
            continue
        tags = _tags(template)
        if "unauth" in tags and not tags & never:
            chosen.append(path)
    return chosen


def templates_archive(root: Path, chosen: list[Path]) -> bytes:
    """The chosen templates as a tar.gz, under `templates/` with their place in the release kept."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in chosen:
            archive.add(path, arcname=f"templates/{path.relative_to(root).as_posix()}", recursive=False)
    return buffer.getvalue()


def host_argv(settings: Any) -> list[str]:
    """Nuclei's command line with the host's temporary directory left as TMP (the network layer's own
    safety switches: no update, no interactsh, excluded types and tags, the rate limit)."""
    return nuclei.argv(f"{TMP}/nuclei", Path(f"{TMP}/templates"), Path(f"{TMP}/targets.txt"),
                       Path(f"{TMP}/results.jsonl"), settings)  # fmt: skip


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "services", "status": status, "detail": detail,
            "findings": {LAYER: count} if count else {}}  # fmt: skip


def findings(host_id: str, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Nuclei's matches as this layer's findings: rule `nuclei-local.<template>`, said to be from the host itself."""
    found, seen = [], set()
    for result in results:
        if result["template"] in seen:
            continue
        seen.add(result["template"])
        found.append({"host_id": host_id, "layer": LAYER, "confidence": "medium",
                      "title": f"{result['name']} at {result['matched']}, checked from the host itself"[:300],
                      "rule": {"id": f"nuclei-local.{result['template']}", "name": result["name"], "ruleset": "nuclei",
                               "severity": result["severity"],
                               **({"reference": result["reference"]} if result.get("reference") else {})},
                      **({"advice": result["advice"]} if result.get("advice") else {})})  # fmt: skip
    return found


def _results(collected: Path, host: Host, outputs: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Nuclei's results the host sent back, or None when they did not arrive (a regular file only)."""
    fetch = outputs.get("fetch")
    if not fetch or fetch.get("failed") or fetch.get("skipped"):
        return None
    path = collected / host.name / "results.jsonl"
    try:
        opened = fdopen_regular(os.open(path, SAFE_READ))
    except OSError:
        return None
    if opened is None:
        return None
    opened[0].close()
    return nuclei.parse(path)[0]


def _judge(host: Host, outputs: dict[str, Any], collected: Path) -> tuple[dict, list, dict | None]:
    arch = str((outputs.get("arch") or {}).get("stdout") or "").strip()
    if arch != ARCH:
        return (
            _row(host, "not_run", f"the pinned Nuclei runs on {ARCH} hosts; this one is {arch or 'unknown'}"),
            [],
            None,
        )
    sockets = str((outputs.get("targets") or {}).get("stdout") or "").split()
    checks = outputs.get("checks") or {}
    if sockets and (checks.get("skipped") or checks.get("rc") not in (0, None)):
        why = " ".join(str(checks.get("stderr") or checks.get("msg") or "the checks did not run").split())[-200:]
        return _row(host, "failed", f"nuclei: {why}"), [], None
    results = _results(collected, host, outputs)
    if results is None:
        return _row(host, "failed", "no results came back from the host"), [], None
    found = findings(host.host_id, results)
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": LAYER, "complete": False}
    detail = f"{len(sockets)} listening sockets checked" if sockets else "no listening TCP socket (or no `ss`) to check"
    return _row(host, "scanned", detail, len(found)), found, coverage


def scan_services(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the services layer."""
    settings = load_posture_config(ctx.home).config.network
    try:
        with tempfile.TemporaryDirectory(prefix="posture-services-") as scratch:
            work = Path(scratch)
            root = content_store(ctx).materialize("nuclei-templates", ensure_private_dir(work / "content"))
            chosen = select_templates(root)
            archive = templates_archive(root, chosen)
            tools, _ = _tool_store(ctx)
            binary = tools.materialize("nuclei", ensure_private_dir(work / "bin")).read_bytes()
            version = tools.version("nuclei")
    except (PostureError, OSError) as exc:
        return {"status": "not_run"}, None, [_row(h, "not_run", f"nuclei: {exc}"[:300]) for h in hosts], {}
    extravars = {"posture_collect_max_bytes": nuclei.MAX_OUTPUT_BYTES,
                 "posture_collect_services_argv": host_argv(settings), "posture_collect_services_tmp": TMP,
                 "posture_collect_services_timeout": settings.nuclei_timeout_seconds}  # fmt: skip
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars,
                                     inputs={"nuclei": binary, "templates.tar.gz": archive})  # fmt: skip
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    rows = [{**r.to_dict(), "layer": "services"} for r in outcome.hosts if r.status != "ok"]
    try:
        if outcome.status == "scope_violation" or outcome.unexpected_hosts:
            return (
                outcome.summary(),
                "the run touched hosts outside the selection: nothing it collected is used",
                rows,
                {},
            )
        found_all, coverage = [], []
        for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
            row, found, covered = _judge(host, outcome.outputs.get(host.name, {}), collected)
            rows.append(row)
            found_all += found
            coverage += [covered] if covered else []
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-services", "scanner": {"name": SCANNER, "version": version},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": found_all}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (services)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"],
                              "templates": len(chosen)}}  # fmt: skip
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested
