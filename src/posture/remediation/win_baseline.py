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
(remediate_windows_fix_facts.yml); the apply is the Windows host-fix apply (a `winfix` plan).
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
from src.posture.remediation import plans, win_config_behaviour, win_fix
from src.posture.remediation.planner import Criteria, require_policy
from src.posture.remediation.win_fix_script import NotAscii, scripts
from src.posture.scanners import hardeningkitty as hk
from src.posture.scanners import pscompare, windows_hardening
from src.posture.service import ServiceContext, _new_run_id, _sha256, findings_query, read_limited

STRING_ITEMS = {"mitigationoptions_fontbocking", "retention", "allocatedasd", "scremoveoption", "autoadminlogon"}
LEFT_TO_INTUNE = {"asrrules", "asronlyexclusions", "excludedextensions", "excludedpaths", "excludedprocesses"}
KINDS = {"DWord", "QWord", "String", "ExpandString", "MultiString"}  # what posture writes back on an undo
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def value_of(check: hk.Check) -> tuple[str, str] | None:
    """(registry kind, data as the facts read it: a multi-string joined with NUL), as HailMary
    writes the list's recommended value; None for what HardeningKitty never writes, and for a
    check its own recommended value does not pass (`notcontains`, `!=`: no value to write)."""
    item = check.item.lower()
    if item in LEFT_TO_INTUNE:
        return None
    if item in STRING_ITEMS:
        written: tuple[str, str] = ("String", check.recommended)
    elif item in hk.JOINED:
        written = ("MultiString", "\0".join(check.recommended.split(";")))
    elif re.fullmatch(r"\d+", check.recommended):
        written = ("DWord", check.recommended)
    else:
        written = ("String", check.recommended)
    return written if _passes(check, *written) else None


def _passes(check: hk.Check, kind: str, data: str) -> bool:
    """The check, as the scan judges it, passes on this value: proved, never assumed."""
    value: object = int(data) if kind == "DWord" else data.split("\0") if kind == "MultiString" else data
    typed = hk._typed(kind, value)
    if typed is None:
        return False
    result, _default = hk._result(check, hk.Read("value", typed))
    return pscompare.passes(check.operator, *hk._compared(check, result))


def _checks(ctx: ServiceContext) -> dict[tuple[str, str], hk.Check]:
    """{(list name, rule id): its check} for every list and role of the configured family."""
    from src.posture.windows_config import _lists

    lists, _version = _lists(ctx)
    return {(flist.name, check.rule_id): check for flist in lists.every() for check in flist.checks}


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria,
            scanner: str = "hardeningkitty") -> dict[str, list[dict[str, Any]]]:  # fmt: skip
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, list[dict[str, Any]]] = {}
    offset = 0
    while by_id:
        page = findings_query(ctx, Filters(hosts=tuple(by_id), layers=("config",), states=ACTIVE_STATES,
                                           scanner=scanner, severities=criteria.severities, limit=500,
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
            notes.append(f"{check.name[:80]}: HardeningKitty leaves it to Intune, or the list's value cannot pass its "
                         f"own check ({check.operator} {check.recommended[:40]}): set it by hand")  # fmt: skip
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
        exists = fact.get("exists") is True
        old_kind, old_data = (
            (str(fact.get("kind") or ""), str(fact.get("data") or "")) if exists else (intent["kind"], "")
        )
        if exists and (old_kind not in KINDS or not _B64.fullmatch(old_data)):
            notes.append(f"{key[0]}\\{key[1]}: its value now is of a kind posture cannot write back: set it by hand")
            continue
        steps[key] = {"op": "reg_set", "key": key[0], "value": key[1], "kind": intent["kind"],
                      "new": base64.b64encode(intent["data"].encode()).decode(), "old_exists": exists,
                      "old_kind": old_kind, "old_data": old_data, "findings": [intent["fp"]]}  # fmt: skip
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
    behaviour = _wanted(ctx, with_identity, criteria, windows_hardening.SCANNER)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted or h.host_id.lower() in behaviour)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no failed baseline or behaviour check"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    checks = _checks(ctx)
    asked: dict[str, tuple[list, list, list, list]] = {}
    for host in hosts:
        notes: list[str] = []
        hid = host.host_id.lower()
        intents, requests = _intents(wanted.get(hid, []), checks, notes)
        b_intents, requests = win_config_behaviour.intents(behaviour.get(hid, []), requests, notes)
        asked[host.name] = (intents, b_intents, requests, notes)
    planned: dict[str, tuple[Any, list]] = {h.name: (_Asking(asked[h.name][2]), []) for h in hosts}
    answers = win_fix._facts(ctx, selection, hosts, actor, planned)
    plan_id = f"plan-{_new_run_id(ctx)}"
    entries = [_entry(plan_id, h, wanted.get(h.host_id.lower(), []), behaviour.get(h.host_id.lower(), []),
                      asked[h.name], answers.get(h.name)) for h in hosts]  # fmt: skip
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


def _merge(primary: list[dict[str, Any]], extra: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The baseline steps, then the behaviour steps, one step per (key, value): a value a baseline
    row and a behaviour both fix is written once, and both findings count for it."""
    seen = {(s["key"], s["value"]): s for s in primary}
    for step in extra:
        key = (step["key"], step["value"])
        if key in seen:
            seen[key]["findings"] = sorted(set(seen[key]["findings"]) | set(step["findings"]))
        else:
            primary.append(step)
            seen[key] = step
    return primary[: win_fix.MAX_STEPS]


def _rule_line(step: dict[str, Any]) -> str:
    if step["op"] == "value_remove":
        return f"remove {step['key']}\\{step['value']}"
    return f"set {step['key']}\\{step['value']} ({step['kind']})"


def _entry(plan_id: str, host: Host, findings: list, b_findings: list, asked: tuple, answers: Any) -> dict[str, Any]:
    intents, b_intents, _requests, notes = asked
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target, "manual": [],
            "findings": sorted(f["posture"]["fingerprint"] for f in (*findings, *b_findings))}  # fmt: skip
    if not isinstance(answers, list):
        return {**base, "status": "failed", "reasons": [str(answers or "the facts run failed")], "notes": notes,
                "rules": []}  # fmt: skip
    try:  # whatever the host sent, a row for it and never an exception that stops the others
        steps = _merge(_steps(intents, answers, notes), win_config_behaviour.steps(b_intents, answers, notes))
    except win_fix.MAX_HOST_ERRORS as exc:
        return {**base, "status": "failed", "reasons": [f"the host's answer could not be read ({type(exc).__name__})"],
                "notes": notes, "rules": []}  # fmt: skip
    if not steps:
        return {**base, "status": "nothing_to_do", "reasons": [], "notes": notes, "rules": []}
    try:
        fix, undo = scripts(plan_id, host.name, steps)
    except NotAscii as exc:
        return {**base, "status": "refused", "reasons": [str(exc)], "notes": notes, "rules": []}
    return {**base, "status": "ready", "reasons": [], "notes": notes, "actions": steps,
            "rules": [_rule_line(s) for s in steps],
            "findings": sorted({f for s in steps for f in s["findings"]}),
            "script": fix, "script_sha256": hashlib.sha256(fix.encode()).hexdigest(),
            "undo": undo, "undo_sha256": hashlib.sha256(undo.encode()).hexdigest()}  # fmt: skip
