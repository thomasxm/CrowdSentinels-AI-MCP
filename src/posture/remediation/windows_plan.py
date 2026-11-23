"""`posture remediate plan --layer os_patches`: Windows updates from MSRC findings to a stored,
hash-pinned plan (src/posture/remediation/plans.py) for a person to approve.

1. Hosts: the selector's in-scope Windows hosts reached over PSRP that have a Windows patch
   identity (`posture_patch_user`, `posture_patch_password_file`: an administrator account).
2. The update: Windows updates are cumulative, so a host needs one, the newest KB its active
   `os_patches` findings name (the one with the highest fixed update revision on its build line);
   it fixes every older finding too.
3. The file: Microsoft's own package from the Microsoft Update Catalog, placed by the operator in
   `<home>/updates/windows/` (posture never downloads it). Microsoft names each file with its
   SHA-1 (`windows10.0-kb5070884-x64_<sha1>.msu`); a file whose content does not match its name, or
   names another KB, is not used. The plan pins its SHA-256.
4. Check mode (remediate_windows_check.yml, the Windows patch identity, read-only): an elevated
   token, the architecture, free space, no reboot already pending, the KB not yet installed.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.regular import SAFE_READ, fdopen_regular
from src.posture.remediation import plans
from src.posture.remediation.planner import Criteria, _wanted_fingerprint, require_policy
from src.posture.service import ServiceContext, _recorded_run, _sha256, findings_query, read_limited

PLAYBOOK = "remediate_windows_check.yml"
UPDATE_FILE = re.compile(r"^windows1[01]\.0-kb([0-9]{6,8})-(x64|arm64)_([0-9a-f]{40})\.msu$")
MIN_FREE_BYTES = 4 << 30  # unpacking a cumulative update needs several times its size
MAX_UPDATE_BYTES = 6 << 30
CHECK_TIMEOUT = 300


def updates_dir(ctx: ServiceContext) -> Path:
    """Where the operator puts the Microsoft Update Catalog files (private to posture's user)."""
    return ensure_private_dir(ctx.home.root / "updates" / "windows")


def _fixed_ubr(version: str) -> int:
    tail = str(version or "").rsplit(".", 1)[-1]
    return int(tail) if tail.isdigit() else -1


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, dict[str, Any]]:
    """Per host id: the newest KB its selected active Windows findings name, and those findings."""
    from src.posture.enrich.views import risk_filters

    risk = risk_filters(criteria.kev_only, criteria.decisions, criteria.due_within_days)
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, dict[str, Any]] = {}
    offset = 0
    while by_id:
        filters = Filters(hosts=tuple(by_id), layers=("os_patches",), states=ACTIVE_STATES, scanner="msrc",
                          severities=criteria.severities, limit=500, offset=offset)  # fmt: skip
        page = findings_query(ctx, filters, risk)
        for finding in page["findings"]:
            _take(found, finding, by_id, criteria)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return found


_OS_FIX = re.compile(r"(?:10\.0|6\.[0-3])\.[0-9]{4,5}\.[0-9]{1,6}")  # a Windows build: what a Windows update fixes


def _take(
    found: dict[str, dict[str, Any]], finding: dict[str, Any], by_id: dict[str, Host], criteria: Criteria
) -> None:
    posture = finding.get("posture") or {}
    fix, fingerprint = posture.get("fix") or {}, str(posture.get("fingerprint") or "")
    host_id = str((finding.get("host") or {}).get("id") or "").lower()
    kbs = [str(r) for r in posture.get("control_refs") or [] if re.fullmatch(r"KB[0-9]{6,8}", str(r))]
    package = str((finding.get("package") or {}).get("name") or "")
    os_fix = _OS_FIX.fullmatch(str(fix.get("version") or "")) is not None
    if not os_fix or (package and not package.startswith("Windows ")):  # Exchange, SQL, Office: their own updates
        return
    if host_id not in by_id or not kbs or fix.get("state") != "fixed" or not _wanted_fingerprint(fingerprint, criteria):
        return
    entry = found.setdefault(host_id, {"kb": None, "ubr": -1, "build": None, "fingerprints": []})
    entry["fingerprints"].append(fingerprint)
    ubr = _fixed_ubr(str(fix.get("version") or ""))
    if ubr > entry["ubr"]:
        entry.update(kb=kbs[0][2:], ubr=ubr, build=fix.get("version"))


def update_file(ctx: ServiceContext, kb: str) -> tuple[dict[str, Any] | None, str | None]:
    """(the catalog file for this KB: name, sha1, sha256, size; or None, why)."""
    folder = updates_dir(ctx)
    names = sorted(n for n in os.listdir(folder) if (m := UPDATE_FILE.fullmatch(n)) and m[1] == kb)
    if not names:
        return None, (f"needs the update file: download KB{kb} for this Windows version from "
                      f"https://catalog.update.microsoft.com/Search.aspx?q=KB{kb} into {folder}")  # fmt: skip
    for name in names:
        checked = _checked_file(folder / name)
        if checked:
            return checked, None
    return None, f"the KB{kb} file in {folder} does not match the SHA-1 in its name (damaged or not Microsoft's)"


def _checked_file(path: Path) -> dict[str, Any] | None:
    match = UPDATE_FILE.fullmatch(path.name)
    try:
        fd = os.open(path, SAFE_READ)
    except OSError:
        return None
    sha1, sha256, size = hashlib.sha1(usedforsecurity=False), hashlib.sha256(), 0
    opened = fdopen_regular(fd)
    if opened is None:
        return None
    handle, info = opened
    with handle:
        if not match or info.st_size > MAX_UPDATE_BYTES:
            return None
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha1.update(block)
            sha256.update(block)
            size += len(block)
    if sha1.hexdigest() != match[3]:
        return None
    return {"file": path.name, "sha1": match[3], "sha256": sha256.hexdigest(), "size": size, "arch": match[2]}


def _state(outputs: dict[str, Any]) -> dict[str, Any] | None:
    import json

    try:
        state = json.loads(str((outputs.get("state") or {}).get("stdout") or ""))
    except ValueError:
        return None
    return state if isinstance(state, dict) else None


def _same_account(reported: str, configured: str) -> bool:
    """The account the host reports is the configured one (`DOMAIN\\user` or `user`)."""
    have, want = str(reported or "").lower(), str(configured or "").lower()
    return have == want or ("\\" not in want and have.rsplit("\\", 1)[-1] == want)


def _prechecks(state: dict[str, Any], update: dict[str, Any], target_ubr: int, host: Host, build: str) -> list[str]:
    reasons = []
    if not _same_account(str(state.get("user") or ""), str(host.patch_user or "")):
        reasons.append(f"connected as {state.get('user')!s:.80}, not the patch account {host.patch_user}")
    line = str(build or "").split(".")[2:3]
    if not line:
        reasons.append("the findings name no build line (their fixed version is missing): re-scan the host")
    elif str(state.get("build")) != line[0]:
        reasons.append(
            f"the host is on build {state.get('build')!s:.12}, not the {line[0]} its findings name: re-scan it"
        )
    if not state.get("elevated"):
        reasons.append("the patch identity has no elevated token (an administrator over PSRP is needed)")
    arch = {"AMD64": "x64", "ARM64": "arm64"}.get(str(state.get("arch")), str(state.get("arch")))
    if arch != update["arch"]:
        reasons.append(f"the file is for {update['arch']}, the host is {state.get('arch')}")
    if int(state.get("free_bytes") or 0) < max(MIN_FREE_BYTES, 3 * update["size"]):
        reasons.append(f"not enough free space on the system drive ({int(state.get('free_bytes') or 0) >> 20} MB)")
    if state.get("pending_reboot"):
        reasons.append(
            f"a reboot is already pending ({', '.join(map(str, state['pending_reboot']))}): restart it first"
        )
    if state.get("kb_installed") or int(state.get("ubr") or 0) >= target_ubr:
        reasons.append("already at or past this update (re-scan the host)")
    if str(state.get("installer")) == "Disabled":
        reasons.append("the Windows Modules Installer service is disabled")
    return reasons


def _entry(host: Host, wanted: dict[str, Any], update: dict[str, Any] | None, why: str | None,
           outputs: dict[str, Any] | None, status: str) -> dict[str, Any]:  # fmt: skip
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target, "kb": wanted["kb"],
            "target_build": wanted["build"], "target_ubr": wanted["ubr"], "findings": sorted(wanted["fingerprints"]),
            **({k: update[k] for k in ("file", "sha1", "sha256", "size")} if update else {})}  # fmt: skip
    if why:
        missing = why.startswith("needs the update file")
        return {**base, "status": "needs_update_file" if missing else "not_ready", "reasons": [why]}
    if status != "ok":
        return {**base, "status": status, "reasons": ["the check did not run"]}
    state = _state(outputs or {})
    if state is None:
        return {**base, "status": "failed", "reasons": ["the check's answer could not be read"]}
    reasons = _prechecks(state, update or {}, wanted["ubr"], host, wanted["build"])
    observed = {"user": state.get("user"), "ubr_before": state.get("ubr"), "product": state.get("product")}
    return {**base, **observed, "status": "not_ready" if reasons else "ready", "reasons": reasons}


def make_windows_plan(ctx: ServiceContext, selector: str, actor: str, criteria: Criteria,
                      acknowledged: frozenset[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    """Plan Windows updates for the selected hosts; the stored plan's id and hash, or why none."""
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    runnable, rows = scanning.scan_plan(ctx, selection, acknowledged, windows=True)
    rows += [{"host": h.name, "status": "not_planned", "detail": "not a Windows host (plan --layer os_packages)"}
             for h in runnable if not h.is_windows]  # fmt: skip
    windows = tuple(h for h in runnable if h.is_windows)
    with_identity = tuple(h for h in windows if h.has_windows_patch_identity)
    rows += [{"host": h.name, "status": "not_planned",
              "detail": "no Windows patch identity (PSRP, posture_patch_user, posture_patch_password_file)"}
             for h in windows if h not in with_identity]  # fmt: skip
    wanted = _wanted(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no selected Windows finding with a fix"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    files = {h.name: update_file(ctx, wanted[h.host_id.lower()]["kb"]) for h in hosts}
    extravars = {"posture_remediate_windows": {h.name: {"kb": wanted[h.host_id.lower()]["kb"]} for h in hosts}}
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, identity="winpatch")
    results = {r.host: r for r in outcome.hosts}
    entries = []
    for host in hosts:
        update, why = files[host.name]
        result = results.get(host.name)
        status = "refused" if outcome.unexpected_hosts or outcome.status == "scope_violation" else (
            result.status if result else "failed")  # fmt: skip
        entries.append(_entry(host, wanted[host.host_id.lower()], update, why, outcome.outputs.get(host.name), status))
    now, policy = ctx.now(), config.remediation
    plan = {
        "plan_version": 1, "plan_id": f"plan-{outcome.run_id}", "kind": "windows", "mode": "cumulative",
        "created_at": now.isoformat(), "created_by": actor,
        "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "check_run_id": outcome.run_id, "criteria": criteria.to_dict(),
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": policy.windows_reboot},
        "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, plan, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan["plan_id"], "sha256": digest, "status": status, "warning": warning, "plan": plan}
