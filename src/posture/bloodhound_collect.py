"""The `bloodhound` layer of `posture scan` (plan P6): the organisation's BloodHound CE fed from the
domain itself. On each Windows host whose inventory names its domain (`posture_ad_domain`),
posture's pinned SharpHound CE runs as the scan identity with DCOnly (collect_bloodhound.yml); the
zip it writes is fetched, checked to describe exactly that domain (a host cannot feed BloodHound a
domain the inventory did not give it), and uploaded with the Upload-Only token. One collection
per domain per run, the first good one. Nothing is filed as findings here: posture's assessment of
the graph is its own step.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import zipfile
from pathlib import Path
from typing import Any

from src.posture import bloodhound
from src.posture.inventory.models import Host
from src.posture.service import PostureError, ServiceContext, _recorded_run, content_store

PLAYBOOK = "collect_bloodhound.yml"
CONTENT = "sharphound"
COLLECTOR_FILES = ("SharpHound.exe", "SharpHound.exe.config")
MAX_COLLECTOR_BYTES = 16 * 1024 * 1024
MAX_DOMAINS_BYTES = 16 * 1024 * 1024


def _row(host: Host, status: str, detail: str) -> dict[str, Any]:
    return {"host": host.name, "layer": "bloodhound", "status": status, "detail": detail, "findings": {}}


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


def collection_domain(data: bytes) -> str | None:
    """The one domain a SharpHound zip describes (its domains file), lower-cased; None when the
    zip names none, several, or cannot be read."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            files = [i for i in bundle.infolist() if i.filename.lower().endswith("domains.json")]
            if len(files) != 1 or files[0].file_size > MAX_DOMAINS_BYTES:
                return None
            with bundle.open(files[0]) as member:
                raw = member.read(MAX_DOMAINS_BYTES + 1)
        items = json.loads(raw).get("data")
    except (zipfile.BadZipFile, ValueError, KeyError, RuntimeError, AttributeError, OSError):
        return None
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        return None
    name = (items[0].get("Properties") or {}).get("name") if isinstance(items[0].get("Properties"), dict) else None
    return name.lower() if isinstance(name, str) and 0 < len(name) <= 253 else None


def _collection(collected: Path, host: Host, outputs: dict[str, Any]) -> bytes | None:
    fetch = outputs.get("fetch")
    if not fetch or fetch.get("failed") or fetch.get("skipped"):
        return None
    try:
        fd = os.open(collected / host.name / "collection.zip", os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        data = handle.read(bloodhound.MAX_UPLOAD_BYTES + 1)
    return data if len(data) <= bloodhound.MAX_UPLOAD_BYTES else None


def _why_not(outputs: dict[str, Any]) -> str:
    run = outputs.get("run") or {}
    try:
        answer = json.loads(str(run.get("stdout") or "{}")[:65536])
    except ValueError:
        answer = {}
    if not isinstance(answer, dict) or not answer:
        reason = " ".join(str(run.get("stderr") or run.get("msg") or "the collector did not run").split())
        return reason[-200:]
    blocked = answer.get("blocked")
    if isinstance(blocked, str) and blocked:
        advice = (" (endpoint protection: allow SharpHound in posture.yaml bloodhound.collection_dir if your "
                  "policy permits)" if "virus" in blocked.lower() or "unwanted" in blocked.lower() else "")  # fmt: skip
        return f"SharpHound could not start: {' '.join(blocked.split())[:200]}{advice}"
    said = " ".join(str(line) for line in (answer.get("said") or [])[-3:] if isinstance(line, str))
    if answer.get("zips") != 1:
        return f"SharpHound wrote {answer.get('zips')} zips (exit {answer.get('exit_code')}): {said[-200:]}"
    return f"its zip was larger than posture reads ({answer.get('zip_bytes')} bytes) or was not fetched"


def _upload_one(ctx: ServiceContext, host: Host, data: bytes, version: str) -> dict[str, Any]:
    described = collection_domain(data)
    if described != host.ad_domain:
        return _row(host, "failed", f"the collection describes {described or 'no single domain'}, the inventory "
                                    f"gives this host {host.ad_domain}: not uploaded")  # fmt: skip
    try:
        sent = bloodhound.upload(ctx, data, f"posture-{host.ad_domain}.zip")
    except bloodhound.BloodHoundError as exc:
        return _row(host, "failed", f"collected, not uploaded: {exc}")
    return _row(host, "scanned", f"SharpHound {version} DCOnly for {host.ad_domain}: {sent['bytes'] // 1024} KiB "
                                 f"uploaded to BloodHound (upload job {sent['job_id']})")  # fmt: skip


def scan_bloodhound(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of `bloodhound`."""
    unnamed = [_row(h, "not_run", "no posture_ad_domain in the inventory: the domain this host may speak for")
               for h in hosts if not h.ad_domain]  # fmt: skip
    hosts = tuple(h for h in hosts if h.ad_domain)
    if not hosts:
        return {"status": "not_run"}, None, unnamed, {}
    try:
        bloodhound.client(ctx, "upload")  # nowhere to send it: nothing is collected
        store = content_store(ctx)
        inputs = collector_files(store.archive_bytes(CONTENT))
        version = store.lock.content[CONTENT].version
    except (PostureError, zipfile.BadZipFile, KeyError) as exc:
        return {"status": "not_run"}, None, unnamed + [_row(h, "not_run", str(exc)) for h in hosts], {}
    from src.posture.config.loader import load_posture_config

    extravars = {"posture_collect_max_bytes": bloodhound.MAX_UPLOAD_BYTES,
                 "posture_collection_dir": load_posture_config(ctx.home).config.bloodhound.collection_dir}  # fmt: skip
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, inputs=inputs)
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    rows = unnamed + [{**r.to_dict(), "layer": "bloodhound"} for r in outcome.hosts if r.status != "ok"]
    try:
        if outcome.status == "scope_violation" or outcome.unexpected_hosts:
            return (
                outcome.summary(),
                "the run touched hosts outside the selection: nothing it collected is used",
                rows,
                {},
            )
        done: set[str] = set()
        for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
            outputs = outcome.outputs.get(host.name, {})
            data = _collection(collected, host, outputs)
            if data is None:
                rows.append(_row(host, "failed", f"no collection: {_why_not(outputs)}"))
            elif host.ad_domain in done:
                rows.append(_row(host, "not_run", f"{host.ad_domain} was already collected in this run"))
            else:
                row = _upload_one(ctx, host, data, version)
                done.update({host.ad_domain} if row["status"] == "scanned" else set())
                rows.append(row)
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    return outcome.summary(), warning, rows, {}
