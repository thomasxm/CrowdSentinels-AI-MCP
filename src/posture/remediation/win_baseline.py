"""`posture remediate plan --layer config` on Windows hosts: the failed registry checks of the
configured baseline (HardeningKitty's lists, scanner `hardeningkitty`) set to the list's
recommended value, the way HardeningKitty's own apply mode (HailMary) writes them, with the value
as it was kept for the undo.

The check is taken from posture's pinned list, never from the finding's text: the finding's rule
id names the list's row (src/posture/scanners/hardeningkitty.py `Check.rule_id`). The value is
written as HailMary writes it: a number as a DWORD, the lists' joined values (Machine, EccCurves,
NullSessionPipes, NullSessionShares) as a multi-string split at `;`, HailMary's few exceptions as
a string, and everything else as a string; the settings HardeningKitty leaves to Intune (ASR
rules, Defender exclusions) are never written. The administrator checks (audit policy, user
rights, ...) are left to a person with the reason.

One read-only run as the Windows patch identity reads each value as it is now
(remediate_winfix_facts.yml); the apply is the Windows host-fix apply (a `winfix` plan).
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import timedelta
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.inventory.models import Host
from src.posture.remediation import plans, win_fix
from src.posture.remediation.planner import Criteria, require_policy
from src.posture.remediation.win_fix_script import scripts
from src.posture.scanners import hardeningkitty as hk
from src.posture.service import ServiceContext, _new_run_id, _sha256, findings_query, read_limited

STRING_ITEMS = {"mitigationoptions_fontbocking", "retention", "allocatedasd", "scremoveoption", "autoadminlogon"}
LEFT_TO_INTUNE = {"asrrules", "asronlyexclusions", "excludedextensions", "excludedpaths", "excludedprocesses"}
KINDS = {"DWord", "String", "MultiString"}


def value_of(check: hk.Check) -> tuple[str, str] | None:
    """(registry kind, data as the facts read it: a multi-string joined with NUL), as HailMary
    writes the list's recommended value; None for what HardeningKitty never writes."""
    item = check.item.lower()
    if item in LEFT_TO_INTUNE:
        return None
    if item in STRING_ITEMS:
        return "String", check.recommended
    if item in hk.JOINED:
        return "MultiString", "\0".join(check.recommended.split(";"))
    if re.fullmatch(r"\d+", check.recommended):
        return "DWord", check.recommended
    return "String", check.recommended


def _checks(ctx: ServiceContext) -> dict[tuple[str, str], hk.Check]:
    """{(list name, rule id): its check} for every list and role of the configured family."""
    from src.posture.windows_config import _lists

    lists, _version = _lists(ctx)
    return {(flist.name, check.rule_id): check for flist in lists.every() for check in flist.checks}


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, list[dict[str, Any]]]:
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, list[dict[str, Any]]] = {}
    offset = 0
    while by_id:
        page = findings_query(ctx, Filters(hosts=tuple(by_id), layers=("config",), states=ACTIVE_STATES,
                                           scanner="hardeningkitty", severities=criteria.severities, limit=500,
                                           offset=offset))  # fmt: skip
        for finding in page["findings"]:
            fingerprint = finding["posture"]["fingerprint"]
            host_id = str((finding.get("host") or {}).get("id") or "").lower()
            if host_id in by_id and (
                not criteria.fingerprints or any(fingerprint.startswith(p) for p in criteria.fingerprints)
            ):
                found.setdefault(host_id, []).append(finding)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return found


def _intents(findings: list[dict[str, Any]], checks: dict, notes: list[str]) -> tuple[list[dict], list[dict]]:
    """(one intent per setting to write, the facts requests)."""
    intents, requests = [], []
    for finding in findings:
        rule = finding.get("rule") or {}
        check = checks.get((str(rule.get("ruleset") or ""), str(rule.get("id") or "")))
        if check is None:
            notes.append(f"{rule.get('id')}: not a check of the configured baseline any more: re-scan the host")
            continue
        wanted = value_of(check)
        if wanted is None:
            notes.append(f"{check.name[:80]}: HardeningKitty leaves this setting to Intune")
            continue
        request = {"t": "value", "k": f"HKEY_LOCAL_MACHINE\\{check.path}", "n": check.item}
        if request not in requests:
            requests.append(request)
        intents.append({"fp": finding["posture"]["fingerprint"], "check": check, "kind": wanted[0], "data": wanted[1],
                        "ask": requests.index(request)})  # fmt: skip
    return intents, requests


def _steps(intents: list[dict], answers: list[Any], notes: list[str]) -> list[dict[str, Any]]:
    steps: dict[tuple[str, str], dict[str, Any]] = {}
    for intent in intents:
        fact = (
            answers[intent["ask"]] if intent["ask"] < len(answers) and isinstance(answers[intent["ask"]], dict) else {}
        )
        check = intent["check"]
        key = (f"HKEY_LOCAL_MACHINE\\{check.path}", check.item)
        if not fact.get("ok"):
            notes.append(f"{key[0]}\\{key[1]}: not read ({fact.get('why') or 'no answer'})")
            continue
        if key in steps:  # two checks of one value: the first list row decides, both findings count
            steps[key]["findings"].append(intent["fp"])
            continue
        old_kind = str(fact.get("kind") or "String") if fact.get("exists") else intent["kind"]
        steps[key] = {"op": "reg_set", "key": key[0], "value": key[1], "kind": intent["kind"],
                      "new": base64.b64encode(intent["data"].encode()).decode(),
                      "old_exists": bool(fact.get("exists")), "old_kind": old_kind if old_kind in KINDS else "String",
                      "old_data": str(fact.get("data") or ""), "findings": [intent["fp"]]}  # fmt: skip
    return list(steps.values())[: win_fix.MAX_STEPS]


def make_baseline_plan(ctx: ServiceContext, selector: str, actor: str, criteria: Criteria,
                       acknowledged: frozenset[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    runnable, rows = scanning.scan_plan(ctx, selection, acknowledged, windows=True)
    windows = tuple(h for h in runnable if h.is_windows)
    with_identity = tuple(h for h in windows if h.has_windows_patch_identity)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no Windows patch identity"}
             for h in windows if h not in with_identity]  # fmt: skip
    wanted = _wanted(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no failed baseline check"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    checks = _checks(ctx)
    asked: dict[str, tuple[list, list, list]] = {}
    for host in hosts:
        notes: list[str] = []
        intents, requests = _intents(wanted[host.host_id.lower()], checks, notes)
        asked[host.name] = (intents, requests, notes)
    planned: dict[str, tuple[Any, list]] = {h.name: (_Asking(asked[h.name][1]), []) for h in hosts}
    answers = win_fix._facts(ctx, selection, hosts, actor, planned)
    plan_id = f"plan-{_new_run_id(ctx)}"
    entries = [_entry(plan_id, h, wanted[h.host_id.lower()], asked[h.name], answers.get(h.name)) for h in hosts]
    now, policy = ctx.now(), config.remediation
    document = {
        "plan_version": 1, "plan_id": plan_id, "kind": "winfix", "mode": "baseline", "created_at": now.isoformat(),
        "created_by": actor, "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "criteria": criteria.to_dict(), "scan_layers": ["config"],
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": False}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, document, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan_id, "sha256": digest, "status": status, "plan": document}


class _Asking:
    """What win_fix._facts reads of a plan: its requests."""

    def __init__(self, requests: list[dict[str, str]]) -> None:
        self.requests = requests


def _entry(plan_id: str, host: Host, findings: list, asked: tuple, answers: Any) -> dict[str, Any]:
    intents, _requests, notes = asked
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target, "manual": [],
            "findings": sorted(f["posture"]["fingerprint"] for f in findings)}  # fmt: skip
    if not isinstance(answers, list):
        return {**base, "status": "failed", "reasons": [str(answers or "the facts run failed")], "notes": notes,
                "rules": []}  # fmt: skip
    steps = _steps(intents, answers, notes)
    if not steps:
        return {**base, "status": "nothing_to_do", "reasons": [], "notes": notes, "rules": []}
    fix, undo = scripts(plan_id, host.name, steps)
    return {**base, "status": "ready", "reasons": [], "notes": notes, "actions": steps,
            "rules": [f"set {s['key']}\\{s['value']} ({s['kind']})" for s in steps],
            "findings": sorted({f for s in steps for f in s["findings"]}),
            "script": fix, "script_sha256": hashlib.sha256(fix.encode()).hexdigest(),
            "undo": undo, "undo_sha256": hashlib.sha256(undo.encode()).hexdigest()}  # fmt: skip
