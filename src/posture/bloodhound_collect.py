"""The `bloodhound` layer of `posture scan`: the organisation's BloodHound CE fed from the
domain itself. For each domain the selected Windows hosts' inventory names (`posture_ad_domain`),
one host runs posture's pinned SharpHound CE as the scan identity with DCOnly
(collect_bloodhound.yml); when it gives no usable collection, the next host of that domain tries
(at most ROUNDS hosts per domain). The zip it writes is fetched, checked to describe that domain
and nothing else, bound to what BloodHound already holds, and rebuilt from the checked objects
before it is uploaded with the Upload-Only token (src/posture/bloodhound_check.py). Nothing is filed
as findings here: posture's assessment of the graph is its own step.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import zipfile
from pathlib import Path
from typing import Any

from src.posture import bloodhound
from src.posture.bloodhound_check import CollectionRefused, check_against_graph, check_isolated
from src.posture.inventory.models import Host
from src.posture.regular import SAFE_READ, fdopen_regular
from src.posture.service import PostureError, ServiceContext, _recorded_run, content_store

PLAYBOOK = "collect_bloodhound.yml"
CONTENT = "sharphound"
COLLECTOR_FILES = ("SharpHound.exe", "SharpHound.exe.config")
MAX_COLLECTOR_BYTES = 16 * 1024 * 1024
ROUNDS = 3  # hosts tried per domain, one after another


def _row(host: Host, status: str, detail: str) -> dict[str, Any]:
    return {"host": host.name, "layer": "bloodhound", "status": status, "detail": detail, "findings": {}}


def _printable(text: Any, limit: int = 200) -> str:
    """Host text for a row: printable characters only, whitespace collapsed, the last `limit`."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())[-limit:]


def collector_files(archive: bytes) -> dict[str, bytes]:
    """SharpHound's executable and its config, from the verified pack archive (in memory)."""
    found: dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        for name in COLLECTOR_FILES:
            info = bundle.getinfo(name)
            with bundle.open(info) as member:
                data = member.read(MAX_COLLECTOR_BYTES + 1)
            if len(data) > MAX_COLLECTOR_BYTES:
                raise PostureError(f"{name} in the SharpHound pack is larger than posture pushes")
            found[name] = data
    return found


def _collection(collected: Path, host: Host, outputs: dict[str, Any]) -> bytes | None:
    fetch = outputs.get("fetch")
    if not fetch or fetch.get("failed") or fetch.get("skipped"):
        return None
    try:
        fd = os.open(collected / host.name / "collection.zip", SAFE_READ)
    except OSError:
        return None
    opened = fdopen_regular(fd)
    if opened is None:
        return None
    with opened[0] as handle:
        data = handle.read(bloodhound.MAX_UPLOAD_BYTES + 1)
    return data if len(data) <= bloodhound.MAX_UPLOAD_BYTES else None


def _why_not(outputs: dict[str, Any]) -> str:
    run = outputs.get("run") or {}
    try:
        answer = json.loads(str(run.get("stdout") or "{}")[:65536])
    except (ValueError, RecursionError):  # the host's own output: anything can be in it
        answer = {}
    if not isinstance(answer, dict) or not answer:
        return _printable(run.get("stderr") or run.get("msg") or "the collector did not run")
    blocked = answer.get("blocked")
    if isinstance(blocked, str) and blocked:
        advice = (" (endpoint protection: allow SharpHound in posture.yaml bloodhound.collection_dir if your "
                  "policy permits)" if "virus" in blocked.lower() or "unwanted" in blocked.lower() else "")  # fmt: skip
        return f"SharpHound could not start: {_printable(blocked)}{advice}"
    lines = answer.get("said")
    said = _printable(
        " ".join(line for line in (lines[-3:] if isinstance(lines, list) else []) if isinstance(line, str))
    )
    if answer.get("zips") != 1:
        return f"SharpHound wrote {_printable(answer.get('zips'), 8)} zips (exit {_printable(answer.get('exit_code'), 12)}): {said}"
    return f"its zip was larger than posture reads ({_printable(answer.get('zip_bytes'), 16)} bytes) or was not fetched"


def _host_row(
    ctx: ServiceContext, host: Host, outputs: dict[str, Any], collected: Path, version: str
) -> dict[str, Any]:
    """One host's result: whatever its output holds or goes wrong is that host's row, never the
    layer's (the other domains' rows are kept)."""
    try:
        data = _collection(collected, host, outputs)
        if data is None:
            return _row(host, "failed", f"no collection: {_why_not(outputs)}")
    except Exception as exc:  # noqa: BLE001 - reported on the host's row, by type only (no host text)
        return _row(host, "failed", f"no collection: unexpected {type(exc).__name__}")
    return _upload_one(ctx, host, data, version)


def _upload_one(ctx: ServiceContext, host: Host, data: bytes, version: str) -> dict[str, Any]:
    """One host's collection checked and uploaded: whatever goes wrong is that host's row, never
    the layer's (the other domains' rows are kept)."""
    try:
        return _check_and_upload(ctx, host, data, version)
    except Exception as exc:  # noqa: BLE001 - reported on the host's row, by type only (no host text)
        return _row(host, "failed", f"the collection is not uploaded: unexpected {type(exc).__name__}")


def _check_and_upload(ctx: ServiceContext, host: Host, data: bytes, version: str) -> dict[str, Any]:
    try:
        collection, checked = check_isolated(data, host.ad_domain or "")
        check_against_graph(bloodhound.client(ctx, "read"), collection)
    except (CollectionRefused, bloodhound.BloodHoundError) as exc:
        return _row(host, "failed", f"the collection is not uploaded: {exc} (the inventory gives this host "
                                    f"{host.ad_domain})")  # fmt: skip
    try:
        sent = bloodhound.upload(ctx, checked, f"posture-{host.ad_domain}.zip")
    except bloodhound.BloodHoundError as exc:
        return _row(host, "failed", f"collected, not uploaded: {exc}")
    return _row(host, "scanned", f"SharpHound {version} DCOnly for {host.ad_domain}: {collection.objects} objects, "
                                 f"{sent['bytes'] // 1024} KiB uploaded to BloodHound (upload job {sent['job_id']})")  # fmt: skip


def _left_reason(domain: str, done: set[str | None], stopped: str) -> str:
    """Why a host still queued was not tried."""
    if domain in done:
        return f"{domain} was collected through another host in this run"
    if stopped:
        return f"{domain}: not tried, posture stopped after {stopped}"
    return f"{domain}: no further host is tried after {ROUNDS} attempts"


def _round(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str, prepared: dict[str, Any]) -> tuple[
    dict[str, Any], str | None, list[dict[str, Any]]
]:  # fmt: skip
    """One playbook run on one host per domain: (run summary, warning, rows)."""
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, prepared["extravars"],
                                     inputs=prepared["inputs"])  # fmt: skip
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    rows = [{**r.to_dict(), "layer": "bloodhound"} for r in outcome.hosts if r.status != "ok"]
    try:
        if outcome.status == "scope_violation" or outcome.unexpected_hosts:
            return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows
        answered = {r.host for r in outcome.hosts if r.status == "ok"}
        rows += [_host_row(ctx, host, outcome.outputs.get(host.name, {}), collected, prepared["version"])
                 for host in hosts if host.name in answered]  # fmt: skip
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    return outcome.summary(), warning, rows


def scan_bloodhound(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of `bloodhound`."""
    rows = [_row(h, "not_run", "no posture_ad_domain in the inventory: the domain this host may speak for")
            for h in hosts if not h.ad_domain]  # fmt: skip
    queues: dict[str, list[Host]] = {}
    for host in sorted((h for h in hosts if h.ad_domain), key=lambda h: h.name):
        queues.setdefault(host.ad_domain or "", []).append(host)
    if not queues:
        return {"status": "not_run"}, None, rows, {}
    try:
        bloodhound.client(ctx, "upload")  # nowhere to send it: nothing is collected
        bloodhound.client(ctx, "read")  # no way to check it against the graph: nothing is collected
        store = content_store(ctx)
        prepared = {"inputs": collector_files(store.archive_bytes(CONTENT)),
                    "version": store.lock.content[CONTENT].version}  # fmt: skip
    except (PostureError, zipfile.BadZipFile, KeyError) as exc:
        return (
            {"status": "not_run"},
            None,
            rows + [_row(h, "not_run", str(exc)) for q in queues.values() for h in q],
            {},
        )
    from src.posture.config.loader import load_posture_config

    prepared["extravars"] = {"posture_collect_max_bytes": bloodhound.MAX_UPLOAD_BYTES,
                             "posture_collection_dir": load_posture_config(ctx.home).config.bloodhound.collection_dir}  # fmt: skip
    summaries: list[dict[str, Any]] = []
    warnings, done, stopped = [], set(), ""
    for _ in range(ROUNDS):
        batch = tuple(q.pop(0) for d, q in sorted(queues.items()) if q and d not in done)
        if not batch:
            break
        try:
            summary, warning, found = _round(ctx, selection, batch, actor, prepared)
        except Exception as exc:  # an executor or ledger failure in a later round: earlier rows are kept
            if not summaries:
                raise
            rows += [_row(h, "failed", f"run failed: {type(exc).__name__}") for h in batch]
            warnings.append(f"a later BloodHound round failed ({type(exc).__name__}): no further rounds")
            stopped = "a later collection round failed"
            break
        summaries.append(summary)
        warnings += [warning] if warning else []
        rows += found
        done |= {h.ad_domain for h in batch for r in found if r["host"] == h.name and r["status"] == "scanned"}
        if warning:  # a run outside its selection, or its ledger entry not written: no further rounds
            stopped = "the previous run's warning"
            break
    rows += [_row(h, "not_run", _left_reason(d, done, stopped)) for d, rest in queues.items() for h in rest]
    # the first run's summary (callers read its run_id), with every round's run named
    summary = {**summaries[0], "rounds": [s.get("run_id") for s in summaries]} if len(summaries) > 1 else summaries[0]
    return summary, "; ".join(warnings) or None, rows, {}
