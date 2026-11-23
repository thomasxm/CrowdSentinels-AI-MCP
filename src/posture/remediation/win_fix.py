"""`posture remediate plan --layer integrity` on Windows hosts: fix what the Windows autostart check
found (scanners `windows-autostart` and `windows-autostart-admin`), never deleting, with an undo
for every change.

- A program without a valid signature, or a system program replaced by a copy of another: the
  entries that start it are disabled (a service's start type set to disabled and the service
  stopped; a Run-style value removed, or the one program taken out of a comma-separated list; a
  scheduled task disabled; a startup-folder file moved aside), then the file itself is moved into a
  folder only SYSTEM and Administrators may open. A file Windows protects (SfcIsFileProtected) is
  put back by System File Checker from the component store instead, its replacement kept.
- Something an account that is not an administrator may change (a program, a folder of the
  machine PATH or a startup folder, a service's registry key or its own descriptor): write is taken
  from those accounts (src/posture/remediation/win_acl.py), proved with the check's own ACL code.
  A missing folder of the machine PATH another account may create is taken out of the PATH.
- A program redirected through Image File Execution Options or silent-exit monitoring: the value
  that redirects it is removed.

Two read-only runs as the host's Windows patch identity: remediate_winfix_collect.yml reads every
autostart entry with the check's own collector, and the controller works out which entries start
what each finding names (src/posture/scanners/windows_entries.py, as the check does); then
remediate_winfix_facts.yml reads each target as it is now. The plan holds the fix and the undo
(src/posture/remediation/win_fix_script.py), both in its hash; the apply runs the approved script
as the patch identity (remediate_winfix_apply.yml).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import timedelta
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.inventory.models import Host
from src.posture.remediation import plans, win_acl
from src.posture.remediation.planner import Criteria, require_policy
from src.posture.remediation.win_fix_script import scripts
from src.posture.scanners import windows_acl as acl
from src.posture.scanners import windows_autostart as judge
from src.posture.scanners import windows_entries as we
from src.posture.service import ServiceContext, _new_run_id, _recorded_run, _sha256, findings_query, read_limited

COLLECT, FACTS = "remediate_winfix_collect.yml", "remediate_winfix_facts.yml"
SCANNERS = ("windows-autostart", "windows-autostart-admin")
RULES = ("persistence.unsigned_autorun", "integrity.unsigned_system_file", "persistence.replaced_program",
         "persistence.hijackable_autorun", "persistence.redirected_program")  # fmt: skip
VALUE_KINDS = {"run", "user_run", "ifeo", "silent_exit", "cmd_autorun", "appinit", "lsa", "netsh", "native",
               "print_monitor", "time_provider", "profiler"}  # entries that are one registry value  # fmt: skip
LISTS = {"winlogon": ",", "appinit": " "}  # values holding several programs
MAX_STEPS = 300
PATH_KEY = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
_WINDOWS_PATH = re.compile(r"[A-Za-z]:\\[^\x00-\x1f\"<>|*?]{0,1000}")


def _own(finding: dict[str, Any]) -> bool:
    return any(s.get("scanner") in SCANNERS for s in (finding.get("posture") or {}).get("sources") or [])


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, list[dict[str, Any]]]:
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, list[dict[str, Any]]] = {}
    offset = 0
    while by_id:
        page = findings_query(ctx, Filters(hosts=tuple(by_id), layers=("integrity",), states=ACTIVE_STATES,
                                           severities=criteria.severities, limit=500, offset=offset))  # fmt: skip
        for finding in page["findings"]:
            fingerprint = finding["posture"]["fingerprint"]
            rule = (finding.get("rule") or {}).get("id")
            host_id = str((finding.get("host") or {}).get("id") or "").lower()
            picked = not criteria.fingerprints or any(fingerprint.startswith(p) for p in criteria.fingerprints)
            if host_id in by_id and picked and _own(finding) and rule in RULES:
                found.setdefault(host_id, []).append(finding)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return found


class _Plan:
    def __init__(self, collected: we.Collected) -> None:
        self.collected = collected
        self.steps: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.requests: list[dict[str, str]] = []

    def ask(self, request: dict[str, str]) -> int:
        if request not in self.requests:
            self.requests.append(request)
        return self.requests.index(request)

    def note(self, target: str, why: str) -> None:
        self.notes.append(f"{target[:200]}: {why}")


def _starting(collected: we.Collected, path: str) -> list[we.Entry]:
    """The entries whose targets name `path` (as the check reads them)."""
    wanted = path.lower()
    return [e for e in collected.entries
            if any(wanted in (c.lower() for c in t.candidates) for t in we.starts(e, collected.env).targets)]  # fmt: skip


def _intents(plan: _Plan, finding: dict[str, Any]) -> list[dict[str, Any]]:
    """What to change for one finding, before the facts: [{op, ..., ask: request index}]."""
    rule, path = finding["rule"]["id"], str((finding.get("package") or {}).get("path") or "")
    fp = finding["posture"]["fingerprint"]
    if rule == "persistence.redirected_program":
        return [{"op": "value_remove", "fp": fp, "key": k, "value": n, "ask": plan.ask({"t": "value", "k": k, "n": n})}
                for e in plan.collected.entries if e.label() == path and e.m in ("ifeo", "silent_exit")
                for k, n in ((e.k, e.n),)]  # fmt: skip
    if rule == "persistence.hijackable_autorun" and not _WINDOWS_PATH.fullmatch(path):
        return _service_access(plan, fp, path)
    if not _WINDOWS_PATH.fullmatch(path):
        plan.note(path, "not a local path posture can name: fix it by hand")
        return []
    if rule == "persistence.hijackable_autorun":
        return _file_access(plan, fp, path)
    intents = [{"op": "file", "fp": fp, "path": path, "rule": rule, "ask": plan.ask({"t": "file", "p": path})}]
    if rule != "integrity.unsigned_system_file":
        intents += [i for e in _starting(plan.collected, path) for i in _entry_off(plan, fp, e, path)]
    return intents


def _entry_off(plan: _Plan, fp: str, entry: we.Entry, path: str) -> list[dict[str, Any]]:
    if entry.m == "service":
        name = entry.k.rstrip("\\").rsplit("\\", 1)[-1]
        return [{"op": "service_off", "fp": fp, "name": name, "ask": plan.ask({"t": "svc", "n": name})}]
    if entry.m == "task":
        return [
            {
                "op": "task_off",
                "fp": fp,
                "path": entry.k,
                "name": entry.n,
                "ask": plan.ask({"t": "task", "p": entry.k, "n": entry.n}),
            }
        ]
    if entry.m == "startup" and entry.x and _WINDOWS_PATH.fullmatch(entry.x):
        return [
            {"op": "file", "fp": fp, "path": entry.x, "rule": "startup", "ask": plan.ask({"t": "file", "p": entry.x})}
        ]
    if (entry.m in VALUE_KINDS or entry.m in LISTS) and entry.k.upper().startswith("HKEY_LOCAL_MACHINE\\"):
        return [{"op": "value", "fp": fp, "key": entry.k, "value": entry.n, "mechanism": entry.m, "path": path,
                 "ask": plan.ask({"t": "value", "k": entry.k, "n": entry.n})}]  # fmt: skip
    plan.note(f"{entry.m} {entry.label()}", f"it starts {path}: disable it by hand (posture does not change this kind)")
    return []


def _service_access(plan: _Plan, fp: str, label: str) -> list[dict[str, Any]]:
    entry = next((e for e in plan.collected.entries if e.label() == label and e.m == "service"), None)
    if entry is None:
        plan.note(label, "no such entry now; nothing to do")
        return []
    name = entry.k.rstrip("\\").rsplit("\\", 1)[-1]
    return [
        {"op": "key_access", "fp": fp, "key": entry.k, "ask": plan.ask({"t": "key", "k": entry.k})},
        {"op": "service_access", "fp": fp, "name": name, "ask": plan.ask({"t": "svc", "n": name})},
    ]


def _file_access(plan: _Plan, fp: str, path: str) -> list[dict[str, Any]]:
    folder = judge.parent(path)
    intents = [{"op": "access", "fp": fp, "path": path, "ask": plan.ask({"t": "file", "p": path})}]
    if folder and folder != path:
        intents.append({"op": "access", "fp": fp, "path": folder, "ask": plan.ask({"t": "file", "p": folder})})
    if any(
        e.m == "path" and (e.d or "").rstrip("\\").lower() == path.rstrip("\\").lower() for e in plan.collected.entries
    ):
        intents.append(
            {"op": "path_entry", "fp": fp, "path": path, "ask": plan.ask({"t": "value", "k": PATH_KEY, "n": "Path"})}
        )
    return intents


# --- from what the host says now to the steps ---------------------------------------------------


def _step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:  # noqa: C901 - one branch per step kind
    op, fp = intent["op"], intent["fp"]
    if not fact.get("ok"):
        plan.note(str(intent.get("path") or intent.get("name") or intent.get("key")), f"not read ({fact.get('why')})")
        return
    if not fact.get("exists"):
        if op not in ("access", "path_entry"):
            plan.note(
                str(intent.get("path") or intent.get("name") or intent.get("key")), "no longer there; nothing to do"
            )
        if op != "path_entry":
            return
    if op == "file":
        if fact.get("folder"):
            plan.note(intent["path"], "a folder, not a program: left alone")
            return
        sfc = bool(fact.get("protected")) and intent["rule"] != "startup"
        plan.steps.append({"op": "sfc" if sfc else "quarantine", "path": intent["path"], "sha256": fact["sha256"],
                           "sddl": fact.get("sddl") or "", "findings": [fp]})  # fmt: skip
    elif op == "service_off":
        if int(fact.get("start", -1)) == 4:
            plan.note(intent["name"], "already disabled; nothing to do")
            return
        plan.steps.append({"op": "service_off", "name": intent["name"], "start": int(fact["start"]),
                           "running": bool(fact.get("running")), "findings": [fp]})  # fmt: skip
    elif op == "task_off":
        plan.steps.append({"op": "task_off", "path": intent["path"], "name": intent["name"],
                           "enabled": bool(fact.get("enabled")), "findings": [fp]})  # fmt: skip
    elif op in ("value", "value_remove"):
        _value_step(plan, intent, fact)
    elif op == "path_entry":
        _path_step(plan, intent, fact)
    elif op in ("access", "key_access", "service_access"):
        _access_step(plan, intent, fact)


def _value_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    base = {"key": intent["key"], "value": intent["value"], "kind": fact["kind"], "data": fact["data"],
            "findings": [intent["fp"]]}  # fmt: skip
    separator = LISTS.get(intent.get("mechanism", ""))
    if intent["op"] == "value_remove" or separator is None:
        plan.steps.append({"op": "value_remove", **base})
        return
    text = base64.b64decode(fact["data"]).decode("utf-8", "replace")
    parts = [p for p in text.split(separator) if p.strip()]
    kept = [p for p in parts if not _runs(p, intent["path"], plan.collected.env)]
    if len(kept) == len(parts):
        plan.note(f"{intent['key']}\\{intent['value']}", f"posture could not find which part starts {intent['path']}")
        return
    new = separator.join(kept) + (separator if text.endswith(separator) and kept else "")
    plan.steps.append({"op": "value_set", **base, "new": base64.b64encode(new.encode()).decode()})


def _runs(part: str, path: str, env: dict[str, str]) -> bool:
    entry = we.Entry(m="run", k="", n="", c=part)
    return any(path.lower() in (c.lower() for c in t.candidates) for t in we.starts(entry, env).targets)


def _path_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    if not fact.get("exists"):
        return
    text = base64.b64decode(fact["data"]).decode("utf-8", "replace")
    parts = text.split(";")
    kept = [p for p in parts if we.wc.windows_path(p, plan.collected.env).rstrip("\\").lower()
            != intent["path"].rstrip("\\").lower()]  # fmt: skip
    if len(kept) == len(parts):
        return
    new = ";".join(kept)
    plan.steps.append({"op": "value_set", "key": PATH_KEY, "value": "Path", "kind": fact["kind"], "data": fact["data"],
                       "new": base64.b64encode(new.encode()).decode(), "findings": [intent["fp"]]})  # fmt: skip


def _access_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    if not fact.get("exists"):
        return  # a missing path: its folder (asked too) is what decides who may create it
    kind = {"access": "file", "key_access": "key", "service_access": "service"}[intent["op"]]
    sddl = str(fact.get("sddl") or "")
    descriptor = acl.parse(sddl, plan.collected.domain_sid)
    if not acl.writers(descriptor, win_acl.WANTED[kind], plan.collected.admins):
        return  # only administrators may change it: nothing to narrow
    target = intent.get("path") or intent.get("key") or intent.get("name")
    try:
        new = win_acl.narrowed(sddl, kind, plan.collected.admins, plan.collected.domain_sid)
    except win_acl.Unfixable as exc:
        plan.note(str(target), str(exc))
        return
    if kind == "service":
        plan.steps.append({"op": "service_sd", "name": intent["name"], "sddl": sddl, "new": _keep_owner(sddl, new),
                           "findings": [intent["fp"]]})  # fmt: skip
    else:
        plan.steps.append({"op": "acl", "kind": kind, "path": target, "sddl": sddl, "new": new,
                           "findings": [intent["fp"]]})  # fmt: skip


def _keep_owner(sddl: str, dacl: str) -> str:
    """A service's whole descriptor for `sc.exe sdset`: the new DACL, and its SACL as it was."""
    sacl = re.search(r"S:[A-Z]*(?:\([^()]*\))*", sddl)
    return dacl + (sacl[0] if sacl else "")


def _merge(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One step per target: the same change asked by several findings addresses them all."""
    merged: dict[str, dict[str, Any]] = {}
    for step in steps:
        key = json.dumps({k: v for k, v in step.items() if k != "findings"}, sort_keys=True)
        if key in merged:
            merged[key]["findings"] = sorted({*merged[key]["findings"], *step["findings"]})
        else:
            merged[key] = dict(step)
    order = {"value_remove": 0, "value_set": 0, "service_off": 1, "task_off": 1, "service_sd": 2, "acl": 2,
             "quarantine": 3, "sfc": 3}  # entries off first, then permissions, then files  # fmt: skip
    return sorted(merged.values(), key=lambda s: order[s["op"]])[:MAX_STEPS]


def _entry(plan_id: str, host: Host, findings: list[dict[str, Any]], collected: Any, facts: Any) -> dict[str, Any]:
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target,
            "findings": sorted(f["posture"]["fingerprint"] for f in findings), "manual": []}  # fmt: skip
    if isinstance(collected, str):
        return {**base, "status": "failed", "reasons": [collected], "notes": [], "rules": []}
    plan, intents = facts
    if not isinstance(intents, list):
        return {**base, "status": "failed", "reasons": [str(intents)], "notes": [], "rules": []}
    steps = _merge(plan.steps)
    if not steps:
        return {**base, "status": "nothing_to_do", "reasons": [], "notes": plan.notes, "rules": []}
    fix, undo = scripts(plan_id, host.name, steps)
    return {**base, "status": "ready", "reasons": [], "notes": plan.notes, "actions": steps,
            "rules": [f"{s['op']} {s.get('path') or s.get('name') or (s.get('key', '') + chr(92) + s.get('value', ''))}" for s in steps],
            "findings": sorted({f for s in steps for f in s["findings"]}),
            "script": fix, "script_sha256": hashlib.sha256(fix.encode()).hexdigest(),
            "undo": undo, "undo_sha256": hashlib.sha256(undo.encode()).hexdigest()}  # fmt: skip


def _collect(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str) -> dict[str, Any]:
    """{host: Collected, or why not}: the first read-only run."""
    run, _warning = _recorded_run(ctx, selection, COLLECT, hosts, actor,
                                  {"posture_collect_max_entries": we.MAX_ENTRIES}, identity="winpatch")  # fmt: skip
    if run.unexpected_hosts or run.status == "scope_violation":
        return {h.name: "the run touched hosts outside the selection" for h in hosts}
    statuses = {r.host: r.status for r in run.hosts}
    found: dict[str, Any] = {}
    for host in hosts:
        answer = (run.outputs.get(host.name) or {}).get("autostart") or {}
        if statuses.get(host.name) != "ok":
            found[host.name] = f"the collection did not run ({statuses.get(host.name, 'not run')})"
            continue
        try:
            collected = we.parse(str(answer.get("stdout") or ""))
        except (we.EntriesError, TypeError, KeyError, AttributeError) as exc:
            found[host.name] = f"the host's answer could not be read ({type(exc).__name__})"
            continue
        found[host.name] = collected if collected.elevated else "the patch identity has no elevated token"
    return found


def _facts(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str,
           planned: dict[str, tuple[Any, list]]) -> dict[str, Any]:  # fmt: skip
    """{host: (plan, intents) with each intent's fact, or why not}: the second read-only run."""
    asking = tuple(h for h in hosts if planned[h.name][0].requests)
    if not asking:
        return {}
    files = {h.name: f"winfix-{n}.txt" for n, h in enumerate(asking)}
    inputs = {files[h.name]: base64.b64encode(json.dumps({"r": planned[h.name][0].requests}).encode()) for h in asking}
    run, _warning = _recorded_run(ctx, selection, FACTS, asking, actor, {"posture_remediate_targets": files},
                                  identity="winpatch", inputs=inputs)  # fmt: skip
    statuses = {r.host: r.status for r in run.hosts}
    found: dict[str, Any] = {}
    for host in asking:
        try:
            answer = json.loads(str(((run.outputs.get(host.name) or {}).get("facts") or {}).get("stdout") or ""))
            answers = list(answer.get("a") or [])
        except (ValueError, AttributeError, TypeError):
            answers = None
        if run.unexpected_hosts or statuses.get(host.name) != "ok" or answers is None:
            found[host.name] = "the facts run failed"
            continue
        found[host.name] = answers
    return found


def make_win_fix_plan(ctx: ServiceContext, selector: str, actor: str, criteria: Criteria,
                      acknowledged: frozenset[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    runnable, rows = scanning.scan_plan(ctx, selection, acknowledged, windows=True)
    windows = tuple(h for h in runnable if h.is_windows)
    with_identity = tuple(h for h in windows if h.has_windows_patch_identity)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no Windows patch identity (PSRP, "
              "posture_patch_user, posture_patch_password_file)"} for h in windows if h not in with_identity]  # fmt: skip
    wanted = _wanted(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no Windows autostart finding posture fixes"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    collected = _collect(ctx, selection, hosts, actor)
    planned: dict[str, tuple[_Plan, list]] = {}
    for host in hosts:
        if isinstance(collected[host.name], we.Collected):
            plan = _Plan(collected[host.name])
            planned[host.name] = (plan, [i for f in wanted[host.host_id.lower()] for i in _intents(plan, f)])
    facts = _facts(ctx, selection, tuple(h for h in hosts if h.name in planned), actor, planned)
    plan_id = f"plan-{_new_run_id(ctx)}"
    entries = []
    for host in hosts:
        if host.name not in planned:
            entries.append(_entry(plan_id, host, wanted[host.host_id.lower()], collected[host.name], None))
            continue
        plan, intents = planned[host.name]
        answers = facts.get(host.name, [])
        if isinstance(answers, list):
            for intent in intents:
                fact = (
                    answers[intent["ask"]]
                    if intent["ask"] < len(answers) and isinstance(answers[intent["ask"]], dict)
                    else {"ok": False, "why": "no answer"}
                )
                _step(plan, intent, fact)
            entries.append(_entry(plan_id, host, wanted[host.host_id.lower()], collected[host.name], (plan, intents)))
        else:
            entries.append(_entry(plan_id, host, wanted[host.host_id.lower()], collected[host.name], (plan, answers)))
    now, policy = ctx.now(), config.remediation
    document = {
        "plan_version": 1, "plan_id": plan_id, "kind": "winfix", "mode": "fix", "created_at": now.isoformat(),
        "created_by": actor, "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "criteria": criteria.to_dict(), "scan_layers": ["integrity"],
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": False}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, document, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan_id, "sha256": digest, "status": status, "plan": document}
