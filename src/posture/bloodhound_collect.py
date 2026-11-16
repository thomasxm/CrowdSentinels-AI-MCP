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
import re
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
MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024  # what SharpHound's JSON may unpack to, in all
# SharpHound CE's output files (SharpHoundCommon DataType): <timestamp>_<type>.json
TYPES = ("users", "groups", "computers", "domains", "gpos", "ous", "containers", "rootcas", "aiacas",
         "ntauthstores", "enterprisecas", "certtemplates", "issuancepolicies", "sites", "siteservers",
         "sitesubnets")  # fmt: skip
SID_TYPES = frozenset({"users", "groups", "computers"})
_MEMBER = re.compile(rf"[0-9]{{8,20}}_({'|'.join(TYPES)})\.json")
_DOMAIN_SID = re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")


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


class CollectionRefused(ValueError):
    """A collection posture will not upload; the message says why (no host text in it)."""


def _members(bundle: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    """type -> member: SharpHound's files only, one per type, within the uncompressed cap."""
    members: dict[str, zipfile.ZipInfo] = {}
    total = 0
    for info in bundle.infolist():
        match = _MEMBER.fullmatch(info.filename)
        if not match or match.group(1) in members:
            raise CollectionRefused("it holds a file that is not one of SharpHound's (or one twice)")
        total += info.file_size
        members[match.group(1)] = info
    if total > MAX_UNCOMPRESSED_BYTES:
        raise CollectionRefused(f"it unpacks to more than {MAX_UNCOMPRESSED_BYTES} bytes")
    if "domains" not in members:
        raise CollectionRefused("it has no domains file")
    return members


def _read(bundle: zipfile.ZipFile, info: zipfile.ZipInfo, kind: str, budget: list[int]) -> list[Any]:
    """One file's objects; `budget`: the decompressed bytes still allowed, across every file (a
    zip's declared sizes can lie, so what is really read is what counts)."""
    with bundle.open(info) as member:
        raw = member.read(budget[0] + 1)
    budget[0] -= len(raw)
    if budget[0] < 0:
        raise CollectionRefused(f"it unpacks to more than {MAX_UNCOMPRESSED_BYTES} bytes")
    document = json.loads(raw)
    meta, data = document.get("meta"), document.get("data")
    if not isinstance(meta, dict) or meta.get("type") != kind or not isinstance(data, list):
        raise CollectionRefused(f"its {kind} file is not SharpHound's shape")
    return data


def _belongs(item: Any, kind: str, domain: str, sid: str) -> bool:
    """Whether one object is the collected domain's: its identifier under the domain's SID (or the
    domain-prefixed well-known form), or for objects named by GUID the domain's SID or name; any
    domain or domain SID it states must be the collected one."""
    if not isinstance(item, dict) or not isinstance(item.get("ObjectIdentifier"), str):
        return False
    identifier, props = item["ObjectIdentifier"].upper(), item.get("Properties")
    props = props if isinstance(props, dict) else {}
    stated_domain, stated_sid = props.get("domain"), props.get("domainsid")
    if stated_domain is not None and str(stated_domain).upper() != domain:
        return False
    if stated_sid is not None and str(stated_sid).upper() != sid:
        return False
    if kind == "domains":
        return identifier == sid
    if kind in SID_TYPES:
        return identifier.startswith(f"{sid}-") or identifier.startswith(f"{domain}-S-1-")
    return stated_domain is not None or stated_sid is not None


def check_collection(data: bytes, domain: str) -> int:
    """The number of objects in a SharpHound zip that describes `domain` and nothing else; raises
    CollectionRefused otherwise (another domain's objects, an unknown file, the cap, a damaged
    zip), so a host can feed BloodHound its own domain only."""
    domain = domain.upper()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            members = _members(bundle)
            budget = [MAX_UNCOMPRESSED_BYTES]
            domains = _read(bundle, members["domains"], "domains", budget)
            if len(domains) != 1 or not isinstance(domains[0], dict):
                raise CollectionRefused("its domains file does not hold exactly one domain")
            props = domains[0].get("Properties") if isinstance(domains[0].get("Properties"), dict) else {}
            sid = str(domains[0].get("ObjectIdentifier", "")).upper()
            if str(props.get("name", "")).upper() != domain or not _DOMAIN_SID.fullmatch(sid):
                raise CollectionRefused("it describes another domain")
            count = 0
            for kind, info in members.items():
                items = domains if kind == "domains" else _read(bundle, info, kind, budget)
                if not all(_belongs(item, kind, domain, sid) for item in items):
                    raise CollectionRefused(f"its {kind} file holds objects of another domain")
                count += len(items)
    except (zipfile.BadZipFile, ValueError, KeyError, RuntimeError, AttributeError, OSError) as exc:
        if isinstance(exc, CollectionRefused):
            raise
        raise CollectionRefused("it cannot be read as a SharpHound zip") from None
    return count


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


def _printable(text: Any, limit: int = 200) -> str:
    """Host text for a row: printable characters only, whitespace collapsed, the last `limit`."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())[-limit:]


def _why_not(outputs: dict[str, Any]) -> str:
    run = outputs.get("run") or {}
    try:
        answer = json.loads(str(run.get("stdout") or "{}")[:65536])
    except ValueError:
        answer = {}
    if not isinstance(answer, dict) or not answer:
        return _printable(run.get("stderr") or run.get("msg") or "the collector did not run")
    blocked = answer.get("blocked")
    if isinstance(blocked, str) and blocked:
        advice = (" (endpoint protection: allow SharpHound in posture.yaml bloodhound.collection_dir if your "
                  "policy permits)" if "virus" in blocked.lower() or "unwanted" in blocked.lower() else "")  # fmt: skip
        return f"SharpHound could not start: {_printable(blocked)}{advice}"
    said = _printable(" ".join(str(line) for line in (answer.get("said") or [])[-3:] if isinstance(line, str)))
    if answer.get("zips") != 1:
        return f"SharpHound wrote {_printable(answer.get('zips'), 8)} zips (exit {_printable(answer.get('exit_code'), 12)}): {said}"
    return f"its zip was larger than posture reads ({answer.get('zip_bytes')} bytes) or was not fetched"


def _upload_one(ctx: ServiceContext, host: Host, data: bytes, version: str) -> dict[str, Any]:
    try:
        objects = check_collection(data, host.ad_domain or "")
    except CollectionRefused as exc:
        return _row(host, "failed", f"the collection is not uploaded: {exc} (the inventory gives this host "
                                    f"{host.ad_domain})")  # fmt: skip
    try:
        sent = bloodhound.upload(ctx, data, f"posture-{host.ad_domain}.zip")
    except bloodhound.BloodHoundError as exc:
        return _row(host, "failed", f"collected, not uploaded: {exc}")
    return _row(host, "scanned", f"SharpHound {version} DCOnly for {host.ad_domain}: {objects} objects, "
                                 f"{sent['bytes'] // 1024} KiB uploaded to BloodHound (upload job {sent['job_id']})")  # fmt: skip


def scan_bloodhound(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of `bloodhound`."""
    unnamed = [_row(h, "not_run", "no posture_ad_domain in the inventory: the domain this host may speak for")
               for h in hosts if not h.ad_domain]  # fmt: skip
    # one host per domain, chosen before the run: each collection is a full LDAP pull of the domain
    chosen: dict[str, Host] = {}
    for host in sorted((h for h in hosts if h.ad_domain), key=lambda h: h.name):
        chosen.setdefault(host.ad_domain or "", host)
    unnamed += [_row(h, "not_run", f"{h.ad_domain} is collected through {chosen[h.ad_domain or ''].name} in this run")
                for h in hosts if h.ad_domain and chosen[h.ad_domain] is not h]  # fmt: skip
    hosts = tuple(chosen.values())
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
        for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
            outputs = outcome.outputs.get(host.name, {})
            data = _collection(collected, host, outputs)
            if data is None:
                rows.append(_row(host, "failed", f"no collection: {_why_not(outputs)}"))
            else:
                rows.append(_upload_one(ctx, host, data, version))
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    return outcome.summary(), warning, rows, {}
