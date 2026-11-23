"""`posture remediate plan --layer config` on pfSense hosts: fix what the pfSense check found
(scanner `pfsense`), through pfSense's own configuration code, each change with an undo:
- a WAN rule that passes any source to anything, or to the firewall's own web interface or SSH:
  the rule is disabled (kept, as pfSense's GUI disables it);
- the web interface over plain HTTP: HTTPS, when a certificate is configured;
- SNMP on with the community `public`: SNMP turned off;
- SSH taking passwords: keys only, when an administrator holds a key.
An account that still accepts the factory password, and the anti-lockout rule of a one-interface
firewall, are left to a person (posture chooses no password and never risks the way in).

A read-only check run as the patch identity (remediate_pfsense_check.yml) reads each target as
it is now with the host's own PHP (files/pfsense_fix_facts.php): a rule's SHA-256, the web
interface's certificate, the administrators' keys. The plan holds the fix and the undo, PHP written
here from fixed text (every value is a number, a hash or posture's own words); on the host the fix
loads pfSense's config.inc, checks each rule is still byte for byte what the plan saw, changes
`$config`, saves it with write_config() (pfSense keeps the previous revision in its own history)
and reloads what changed. The apply (remediate_pfsense_apply.yml) runs the script only when its
SHA-256 is the approved one.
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
from src.posture.remediation import plans
from src.posture.remediation.planner import Criteria, require_policy
from src.posture.service import ServiceContext, _new_run_id, _recorded_run, _sha256, findings_query, read_limited

CHECK = "remediate_pfsense_check.yml"
_RULE = re.compile(r"config\.xml filter rule ([0-9]{1,4})(?: \(.*\))?")
_SHA = re.compile(r"[0-9a-f]{64}")
_TRACKER = re.compile(r"[0-9]{0,20}")
BY_HAND = {
    "access.default_password": "give the account a new password now (System > User Manager, or at the console "  # pragma: allowlist secret (a rule id)
    "`pfSsh.php playback changepassword <account>`): posture never chooses a password",
    "network.wan_port_forward": "inventory: limit the forward to the sources that need it (Firewall > NAT)",
}


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, list[dict[str, Any]]]:
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, list[dict[str, Any]]] = {}
    offset = 0
    while by_id:
        page = findings_query(ctx, Filters(hosts=tuple(by_id), layers=("config", "network"), states=ACTIVE_STATES,
                                           scanner="pfsense", severities=criteria.severities, limit=500,
                                           offset=offset))  # fmt: skip
        for finding in page["findings"]:
            fp = finding["posture"]["fingerprint"]
            host_id = str((finding.get("host") or {}).get("id") or "").lower()
            if host_id in by_id and (not criteria.fingerprints or any(fp.startswith(p) for p in criteria.fingerprints)):
                found.setdefault(host_id, []).append(finding)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return found


def intents(findings: list[dict[str, Any]], notes: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(what to change per finding, the check's requests)."""
    found, requests = [], []

    def ask(request: dict[str, Any]) -> int:
        if request not in requests:
            requests.append(request)
        return requests.index(request)

    for finding in findings:
        rule = str((finding.get("rule") or {}).get("id") or "")
        path = str((finding.get("package") or {}).get("path") or "")
        fp = finding["posture"]["fingerprint"]
        numbered = _RULE.fullmatch(path)
        if rule in ("network.wan_any_rule", "network.wan_management") and numbered:
            found.append(
                {"op": "rule_off", "fp": fp, "n": int(numbered[1]), "ask": ask({"t": "rule", "n": int(numbered[1])})}
            )
        elif rule == "config.webgui_http":
            found.append({"op": "https", "fp": fp, "ask": ask({"t": "webgui"})})
        elif rule == "config.snmp_public":
            found.append({"op": "snmp_off", "fp": fp, "ask": ask({"t": "snmp"})})
        elif rule == "config.ssh_password":
            found.append({"op": "ssh_keys", "fp": fp, "ask": ask({"t": "ssh"})})
        elif rule == "network.wan_management":
            notes.append(f"{path[:80]}: turning the anti-lockout rule off can lock you out; on a one-interface "
                         "firewall, add a LAN-side interface first, then System > Advanced > Admin Access")  # fmt: skip
        else:
            notes.append(f"{rule}: {BY_HAND.get(rule, 'posture has no fix for it')}")
    return found, requests


def steps(wanted: list[dict[str, Any]], answers: list[Any], notes: list[str]) -> list[dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for intent in wanted:
        fact = (
            answers[intent["ask"]] if intent["ask"] < len(answers) and isinstance(answers[intent["ask"]], dict) else {}
        )
        op = intent["op"]
        key = f"{op}:{intent.get('n', '')}"
        if not fact.get("ok"):
            notes.append(f"{key}: not read ({fact.get('why') or 'no answer'})")
            continue
        if key in out:
            out[key]["findings"].append(intent["fp"])
            continue
        step = _step(intent, fact, notes)
        if step is not None:
            out[key] = {**step, "findings": [intent["fp"]]}
    return list(out.values())


def _step(intent: dict[str, Any], fact: dict[str, Any], notes: list[str]) -> dict[str, Any] | None:
    op = intent["op"]
    if op == "rule_off":
        if not fact.get("exists") or fact.get("disabled"):
            notes.append(f"filter rule {intent['n']}: gone or already disabled; nothing to do")
            return None
        if not _SHA.fullmatch(str(fact.get("sha256") or "")) or not _TRACKER.fullmatch(str(fact.get("tracker") or "")):
            notes.append(f"filter rule {intent['n']}: not read safely; disable it by hand")
            return None
        return {"op": op, "index": intent["n"] - 1, "sha256": fact["sha256"], "tracker": fact.get("tracker") or ""}
    if op == "https":
        if fact.get("protocol") != "http":
            return None
        if not fact.get("cert"):
            notes.append("webgui: no certificate is configured for it: pick one in System > Advanced > Admin Access")
            return None
        return {"op": op}
    if op == "snmp_off":
        return {"op": op} if fact.get("enabled") and fact.get("public") else None
    if not fact.get("enabled") or fact.get("keyonly") in ("enabled", "both"):
        return None
    if int(fact.get("keys") or 0) < 1:
        notes.append("ssh: no administrator holds a key: add one in System > User Manager before keys only")
        return None
    return {"op": op, "keyonly": str(fact.get("keyonly") or "")[:16]}


HEAD = """<?php
// CrowdSentinel posture pfSense fixes (plan {plan}) for {host}: run as root, once approved.
require_once("config.inc");
require_once("util.inc");
require_once("filter.inc");
require_once("services.inc");
global $config;
$xml = simplexml_load_file('/cf/conf/config.xml');
$rules = [];
foreach ($xml->filter->rule as $r) {{ $rules[] = $r; }}
$failed = false;
$changed = [];
function report($n, $what, $text) {{ echo "posture: $n $what $text\\n"; }}
"""

TAIL = """if ($changed) {{
    write_config('CrowdSentinel posture {plan}');
    if (isset($changed['filter'])) {{ filter_configure(); }}
    if (isset($changed['webgui'])) {{ send_event('service restart webgui'); }}
    if (isset($changed['ssh'])) {{ send_event('service restart sshd'); }}
    if (isset($changed['snmp'])) {{ services_snmpd_configure(); }}
}}
if ($failed) {{ echo "posture: some fixes failed\\n"; exit(1); }}
echo "posture: host fixes done\\n";
"""


def _php(n: int, s: dict[str, Any], undo: bool) -> str:
    op = s["op"]
    if op == "rule_off" and not undo:
        i = int(s["index"])
        return (f"if (isset($rules[{i}]) && hash('sha256', $rules[{i}]->asXML()) === '{s['sha256']}' && "
                f"isset($config['filter']['rule'][{i}])) {{ $config['filter']['rule'][{i}]['disabled'] = true; "
                f"$changed['filter'] = 1; report({n}, 'done', 'filter rule {i + 1} disabled'); }} "
                f"else {{ report({n}, 'skipped', 'filter rule {i + 1} changed since the plan'); }}\n")  # fmt: skip
    if op == "rule_off":
        i, tracker = int(s["index"]), s["tracker"]
        same = f"(string)($config['filter']['rule'][{i}]['tracker'] ?? '') === '{tracker}'" if tracker else "true"
        return (f"if (isset($config['filter']['rule'][{i}]) && {same}) {{ unset($config['filter']['rule'][{i}]['disabled']); "
                f"$changed['filter'] = 1; report({n}, 'done', 'filter rule {i + 1} enabled again'); }} "
                f"else {{ report({n}, 'skipped', 'filter rule {i + 1} is not the one the plan changed'); }}\n")  # fmt: skip
    if op == "https":
        value = "http" if undo else "https"
        return (f"$config['system']['webgui']['protocol'] = '{value}'; $changed['webgui'] = 1; "
                f"report({n}, 'done', 'web interface over {value}');\n")  # fmt: skip
    if op == "snmp_off":
        change = "$config['snmpd']['enable'] = true" if undo else "unset($config['snmpd']['enable'])"
        return f"{change}; $changed['snmp'] = 1; report({n}, 'done', 'SNMP {'on' if undo else 'off'}');\n"
    old = s["keyonly"]
    change = ((f"$config['system']['ssh']['sshdkeyonly'] = '{old}'" if old else "unset($config['system']['ssh']['sshdkeyonly'])")
              if undo else "$config['system']['ssh']['sshdkeyonly'] = 'enabled'")  # fmt: skip
    return f"{change}; $changed['ssh'] = 1; report({n}, 'done', 'SSH {'as before' if undo else 'keys only'}');\n"


def scripts(plan_id: str, host: str, items: list[dict[str, Any]]) -> tuple[str, str]:
    head = HEAD.format(plan=plan_id, host=re.sub(r"[^A-Za-z0-9._-]", "_", host))
    fix = [head, *(_php(n, s, False) for n, s in enumerate(items, 1)), TAIL.format(plan=plan_id)]
    undo = [head, *reversed([_php(n, s, True) for n, s in enumerate(items, 1)]), TAIL.format(plan=plan_id)]
    return "".join(fix), "".join(undo)


def _facts(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str,
           requests: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:  # fmt: skip
    asking = tuple(h for h in hosts if requests[h.name])
    if not asking:
        return {}
    extravars = {"posture_remediate_requests": {h.name: base64.b64encode(json.dumps(requests[h.name]).encode()).decode()
                                                for h in asking}}  # fmt: skip
    run, _warning = _recorded_run(ctx, selection, CHECK, asking, actor, extravars, identity="patch")
    statuses = {r.host: r.status for r in run.hosts}
    found: dict[str, Any] = {}
    for host in asking:
        try:
            answer = json.loads(str(((run.outputs.get(host.name) or {}).get("facts") or {}).get("stdout") or ""))
        except ValueError:
            answer = {}
        ok = not run.unexpected_hosts and statuses.get(host.name) == "ok" and isinstance(answer.get("a"), list)
        found[host.name] = (
            answer["a"] if ok else f"the check did not run ({answer.get('error') or statuses.get(host.name)})"
        )
    return found


def make_pfsense_plan(ctx: ServiceContext, selector: str, actor: str, criteria: Criteria,
                      acknowledged: frozenset[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    runnable, rows = scanning.scan_plan(ctx, selection, acknowledged, freebsd=True)
    freebsd = tuple(h for h in runnable if h.is_freebsd)
    with_identity = tuple(h for h in freebsd if h.patch_user and h.patch_key)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no patch identity"} for h in freebsd
             if h not in with_identity]  # fmt: skip
    wanted = _wanted(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted)
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    planned: dict[str, tuple[list, list, list[str]]] = {}
    for host in hosts:
        notes: list[str] = []
        planned[host.name] = (*intents(wanted[host.host_id.lower()], notes), notes)
    answers = _facts(ctx, selection, hosts, actor, {name: p[1] for name, p in planned.items()})
    plan_id = f"plan-{_new_run_id(ctx)}"
    entries = []
    for host in hosts:
        wanted_here, _requests, notes = planned[host.name]
        base_entry = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target, "manual": [],
                      "findings": sorted(f["posture"]["fingerprint"] for f in wanted[host.host_id.lower()])}  # fmt: skip
        got = answers.get(host.name, [])
        if not isinstance(got, list):
            entries.append({**base_entry, "status": "failed", "reasons": [got], "notes": notes, "rules": []})
            continue
        items = steps(wanted_here, got, notes)
        if not items:
            entries.append({**base_entry, "status": "nothing_to_do", "reasons": [], "notes": notes, "rules": []})
            continue
        fix, undo = scripts(plan_id, host.name, items)
        entries.append({**base_entry, "status": "ready", "reasons": [], "notes": notes, "actions": items,
                        "rules": [s["op"] + (f" {s['index'] + 1}" if "index" in s else "") for s in items],
                        "findings": sorted({f for s in items for f in s["findings"]}),
                        "script": fix, "script_sha256": hashlib.sha256(fix.encode()).hexdigest(),
                        "undo": undo, "undo_sha256": hashlib.sha256(undo.encode()).hexdigest()})  # fmt: skip
    now, policy = ctx.now(), config.remediation
    document = {
        "plan_version": 1, "plan_id": plan_id, "kind": "pfsensefix", "mode": "fix", "created_at": now.isoformat(),
        "created_by": actor, "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "criteria": criteria.to_dict(), "scan_layers": ["config"],
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": False}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, document, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan_id, "sha256": digest, "status": status, "plan": document}
