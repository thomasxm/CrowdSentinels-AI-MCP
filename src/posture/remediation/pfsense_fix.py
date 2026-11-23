"""`posture remediate plan --layer config` on pfSense hosts: fix what the pfSense check found
(scanner `pfsense`), through pfSense's own configuration code, each change with an undo:
- a WAN rule that passes any source to anything: the rule is disabled (kept, as pfSense's GUI
  disables it), never when posture's own session comes in on that rule's interface;
- the web interface over plain HTTP: HTTPS, when a certificate is configured;
- SNMP on with the community `public`: SNMP turned off;
- SSH taking passwords: keys only, when an administrator holds a key.
An account that still accepts the factory password, a WAN rule that opens the firewall's own web
interface or SSH (how it is managed from outside), and the anti-lockout rule of a one-interface
firewall are left to a person: posture chooses no password and never risks the way in.

A read-only check run as the patch identity (remediate_pfsense_check.yml) reads each target as
it is now with the host's own PHP (files/pfsense_fix_facts.php): a rule's SHA-256, the web
interface's certificate, the administrators' keys. The plan holds the fix and the undo, PHP written
here from fixed text (every value is a number, a hash or posture's own words); on the host the fix
loads pfSense's config.inc, checks each rule is still byte for byte what the plan saw (and its
tracker in the live configuration), records the step under /cf/conf before it changes `$config`,
saves it with write_config() (pfSense keeps the previous revision in its own history), reads each
change back from the saved config.xml and reloads what changed. The undo acts only on recorded
steps, and only while each setting is still as the fix left it. The apply (remediate_pfsense_apply.yml) runs the script only when its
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
from src.posture.scanners import pfsense as pfsense_scanner
from src.posture.service import ServiceContext, _new_run_id, _recorded_run, _sha256, findings_query, read_limited

CHECK = "remediate_pfsense_check.yml"
_RULE = re.compile(r"config\.xml filter rule ([0-9]{1,4})(?: \(.*\))?", re.DOTALL)
KEYONLY = ("", "enabled", "both")  # the values pfSense writes for sshdkeyonly: nothing else reaches the undo
MAX_SCRIPT = 64 << 10  # bytes: the script travels on the command line (FreeBSD's argument limit)
_SHA = re.compile(r"[0-9a-f]{64}")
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
    found: list[dict[str, Any]] = []
    requests: list[dict[str, Any]] = []
    asked: dict[str, int] = {}

    def ask(request: dict[str, Any]) -> int:
        key = json.dumps(request, sort_keys=True)
        if key not in asked:
            asked[key] = len(requests)
            requests.append(request)
        return asked[key]

    for finding in findings:
        rule = str((finding.get("rule") or {}).get("id") or "")
        path = str((finding.get("package") or {}).get("path") or "")
        fp = finding["posture"]["fingerprint"]
        numbered = _RULE.fullmatch(path)
        if rule == "network.wan_management" and numbered:
            notes.append(f"{path[:80]}: this rule is how the firewall is managed from the WAN: limit its source to "
                         "your administrators' addresses (Firewall > Rules > WAN), or disable it once you manage "
                         "the firewall another way")  # fmt: skip
        elif rule == "network.wan_any_rule" and numbered:
            found.append(
                {
                    "op": "rule_off",
                    "fp": fp,
                    "n": int(numbered[1]),
                    "rule": rule,
                    "label": path,
                    "ask": ask({"t": "rule", "n": int(numbered[1])}),
                }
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


def steps(wanted: list[dict[str, Any]], answers: list[Any], notes: list[str],
          now: set[tuple[str, str]]) -> list[dict[str, Any]]:  # fmt: skip
    """The steps from what the host says now; `now`: the (rule, label) of the WAN rule findings the
    pfSense check's own reader gives now (a rule is disabled only while it is still one)."""
    out: dict[str, dict[str, Any]] = {}
    for intent in wanted:
        fact = answers[intent["ask"]] if intent["ask"] < len(answers) else None
        op = intent["op"]
        key = f"{op}:{intent.get('n', '')}"
        if not isinstance(fact, dict) or fact.get("ok") is not True:
            notes.append(f"{key}: not read")
            continue
        if op == "rule_off" and (intent["rule"], intent["label"]) not in now:
            notes.append(f"filter rule {intent['n']}: not the rule the scan found there any more: re-scan the host")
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
        if fact.get("exists") is not True or fact.get("disabled") is True:
            notes.append(f"filter rule {intent['n']}: gone or already disabled; nothing to do")
            return None
        tracker = str(fact.get("tracker") or "")
        if not _SHA.fullmatch(str(fact.get("sha256") or "")) or not re.fullmatch(r"[0-9]{1,20}", tracker):
            notes.append(f"filter rule {intent['n']}: it has no tracker (or was not read safely): disable it by hand")
            return None
        return {"op": op, "index": intent["n"] - 1, "sha256": fact["sha256"], "tracker": tracker}
    if op == "https":
        if fact.get("protocol") != "http":
            return None
        if fact.get("cert") is not True:
            notes.append("webgui: no certificate is configured for it: pick one in System > Advanced > Admin Access")
            return None
        if not fact.get("port") and fact.get("antilockout") is not True:
            notes.append("webgui: on its default port with the anti-lockout rule off, HTTPS (443) may not be let in: "
                         "change it by hand")  # fmt: skip
            return None
        return {"op": op}
    if op == "snmp_off":
        return {"op": op} if fact.get("enabled") is True and fact.get("public") is True else None
    keyonly, keys = fact.get("keyonly"), fact.get("keys")
    if fact.get("enabled") is not True or keyonly in ("enabled", "both"):
        return None
    if keyonly not in KEYONLY or not isinstance(keys, int) or isinstance(keys, bool):
        notes.append("ssh: its settings were not read safely: set keys only by hand")
        return None
    if keys < 1:
        notes.append("ssh: no administrator holds a key: add one in System > User Manager before keys only")
        return None
    return {"op": op, "keyonly": keyonly}


HEAD = """<?php
// CrowdSentinel posture pfSense {what} (plan {plan}) for {host}: run as root, once approved.
require_once("config.inc");
require_once("util.inc");
require_once("interfaces.inc");
require_once("filter.inc");
require_once("services.inc");
global $config;
$crowdsentinel_xml = simplexml_load_file('/cf/conf/config.xml');
$crowdsentinel_rules = [];
if ($crowdsentinel_xml !== false) {{ foreach ($crowdsentinel_xml->filter->rule as $r) {{ $crowdsentinel_rules[] = $r; }} }}
$crowdsentinel_failed = false;
$crowdsentinel_changed = [];
$crowdsentinel_did = [];  // the steps this run changed
$crowdsentinel_dir = '/cf/conf/crowdsentinel-posture/{plan}';  // kept with the configuration (/var may be a RAM disk)
function crowdsentinel_report($n, $what, $text) {{ echo "posture: $n $what $text\\n"; }}
function crowdsentinel_receipt($n) {{  // written before the fix changes anything: no receipt, no change
    global $crowdsentinel_dir;
    if (!is_dir($crowdsentinel_dir) && !@mkdir($crowdsentinel_dir, 0700, true)) {{ return false; }}
    return @file_put_contents($crowdsentinel_dir . '/done', "$n\\n", FILE_APPEND | LOCK_EX) !== false;
}}
function crowdsentinel_unreceipt($done) {{  // the configuration was not saved: these steps never happened
    global $crowdsentinel_dir;
    $kept = array_diff((array)@file($crowdsentinel_dir . '/done', FILE_IGNORE_NEW_LINES), array_map('strval', $done));
    @file_put_contents($crowdsentinel_dir . '/done', $kept ? implode("\\n", $kept) . "\\n" : '');
}}
function crowdsentinel_receipted($n) {{
    global $crowdsentinel_dir;
    $done = @file($crowdsentinel_dir . '/done', FILE_IGNORE_NEW_LINES);
    return is_array($done) && in_array((string)$n, $done, true);
}}
function crowdsentinel_rule($i, $tracker) {{  // the rule at $i in the live configuration is the one the plan saw
    global $config;
    return isset($config['filter']['rule'][$i]) && (string)($config['filter']['rule'][$i]['tracker'] ?? '') === $tracker;
}}
function crowdsentinel_session() {{  // this SSH session's "client port server port": sudo clears it from our
    // environment, so it is read from the nearest process above that still has it (procstat -e)
    static $found = null;
    if ($found !== null) {{ return $found; }}
    $conn = trim((string)getenv('SSH_CONNECTION'));
    for ($pid = getmypid(), $hop = 0; $conn === '' && $pid > 1 && $hop < 16; $hop++) {{
        $ppid = (int)trim((string)shell_exec('/bin/ps -o ppid= -p ' . (int)$pid . ' 2>/dev/null'));
        if ($ppid <= 1) {{ break; }}
        $env = (string)shell_exec('/usr/bin/procstat -e ' . $ppid . ' 2>/dev/null');
        if (preg_match('/(?:^|\\s)SSH_CONNECTION=(\\S+ [0-9]+ \\S+ [0-9]+)/', $env, $m)) {{ $conn = $m[1]; }}
        $pid = $ppid;
    }}
    $found = preg_split('/\\s+/', $conn);
    return $found;
}}
function crowdsentinel_own_way($ifaces) {{  // this session comes in on one of these interfaces, or that cannot be told
    $conn = crowdsentinel_session();
    if (count($conn) !== 4 || !filter_var($conn[0], FILTER_VALIDATE_IP) || !filter_var($conn[2], FILTER_VALIDATE_IP)) {{
        return true;
    }}
    $six = strpos($conn[0], ':') !== false;
    $route = [];
    exec('/sbin/route -n get ' . ($six ? '-inet6 ' : '') . escapeshellarg($conn[0]) . ' 2>/dev/null', $route, $rc);
    $out = '';
    foreach ($route as $line) {{ if (preg_match('/^\\s*interface:\\s*(\\S+)/', $line, $m)) {{ $out = $m[1]; }} }}
    if ($rc !== 0 || $out === '') {{ return true; }}
    // a tunnel (OpenVPN, WireGuard, IPsec, GRE, PPP servers...) is carried over some interface, perhaps
    // this one, perhaps let in by this very rule: never cut
    if (preg_match('/^(ovpn|wg|tun|tap|ipsec|enc|gif|gre|l2tp|pptp|poes|ppp|ng)/', $out)) {{ return true; }}
    global $config;
    $assigned = false;  // only an interface the firewall has assigned (not a tunnel) is "not our way in"
    foreach (array_keys((array)($config['interfaces'] ?? [])) as $name) {{
        if ((string)get_real_interface($name, $six ? 'inet6' : 'all') === $out) {{ $assigned = true; }}
    }}
    if (!$assigned) {{ return true; }}
    foreach (explode(',', (string)$ifaces) as $iface) {{
        $real = (string)get_real_interface(trim($iface), $six ? 'inet6' : 'all');
        $addresses = [];
        exec('/sbin/ifconfig ' . escapeshellarg($real) . ' 2>/dev/null', $addresses, $rc);
        if ($real === '' || $real === $out || $rc !== 0) {{ return true; }}
        foreach ($addresses as $line) {{
            if (preg_match('/^\\s*inet6?\\s+([0-9A-Fa-f:.]+)/', $line, $m) && strcasecmp($m[1], $conn[2]) === 0) {{ return true; }}
        }}
    }}
    return false;
}}
"""

SAVE = """if ($crowdsentinel_changed) {{
    $crowdsentinel_saved = write_config('CrowdSentinel posture {plan}');
    $crowdsentinel_after = simplexml_load_file('/cf/conf/config.xml');
    if ($crowdsentinel_saved === false || $crowdsentinel_saved === -1 || $crowdsentinel_after === false) {{
        echo "posture: the configuration was not saved\\n";
        {unsaved}
        exit(1);
    }}
"""

TAIL = """    if (isset($crowdsentinel_changed['filter'])) {{ filter_configure(); }}
    if (isset($crowdsentinel_changed['webgui'])) {{ send_event('service restart webgui'); }}
    if (isset($crowdsentinel_changed['ssh'])) {{ send_event('service restart sshd'); }}
    if (isset($crowdsentinel_changed['snmp'])) {{ services_snmpd_configure(); }}
}}
if ($crowdsentinel_failed) {{ echo "posture: some steps failed\\n"; exit(1); }}
echo "posture: {done}\\n";
"""

UNDONE = """    if (!$crowdsentinel_failed) {{ crowdsentinel_unreceipt(array_keys($crowdsentinel_did)); }}  // undone: a later undo
    // acts on them only after a new fix
""".format()
_OWN = "posture's own session comes in on this rule's interface (or that could not be told): disable it by hand"


def _php_fix(n: int, s: dict[str, Any]) -> str:
    """One fix step: checked, its receipt written, then `$config` changed."""
    op = s["op"]
    if op == "rule_off":
        i, sha, tracker = int(s["index"]), s["sha256"], s["tracker"]
        check = (f"isset($crowdsentinel_rules[{i}]) && hash('sha256', $crowdsentinel_rules[{i}]->asXML()) === '{sha}' "
                 f"&& crowdsentinel_rule({i}, '{tracker}')")  # fmt: skip
        guard = (f"if (crowdsentinel_own_way($config['filter']['rule'][{i}]['interface'] ?? '')) "
                 f"{{ crowdsentinel_report({n}, 'skipped', \"{_OWN}\"); }} else")  # fmt: skip
        change = f"$config['filter']['rule'][{i}]['disabled'] = true; $crowdsentinel_changed['filter'] = 1"
        what, why = f"filter rule {i + 1} disabled", f"filter rule {i + 1} changed since the plan"
    elif op == "https":
        check, guard, why = "true", "", ""
        change = (
            "$config['system']['webgui']['protocol'] = 'https'; $crowdsentinel_changed['webgui'] = 1; "
            "$crowdsentinel_changed['filter'] = 1"
        )  # the anti-lockout rule's ports are written at a filter reload
        what = "web interface over https"
    elif op == "snmp_off":
        check, guard, why = "true", "", ""
        change, what = "unset($config['snmpd']['enable']); $crowdsentinel_changed['snmp'] = 1", "SNMP off"
    else:
        check, guard, why = "true", "", ""
        change = "$config['system']['ssh']['sshdkeyonly'] = 'enabled'; $crowdsentinel_changed['ssh'] = 1"
        what = "SSH keys only"
    act = (f"{guard} if (!crowdsentinel_receipt({n})) {{ $crowdsentinel_failed = true; "
           f"crowdsentinel_report({n}, 'failed', 'its receipt could not be written: nothing changed'); }} "
           f"else {{ {change}; $crowdsentinel_did[{n}] = 1; crowdsentinel_report({n}, 'done', '{what}'); }}")  # fmt: skip
    if check == "true":
        return act + "\n"
    return f"if ({check}) {{ {act} }} else {{ crowdsentinel_report({n}, 'skipped', '{why}'); }}\n"


def _php_undo(n: int, s: dict[str, Any]) -> str:
    """One undo step: only a step the fix recorded, only while the setting is as the fix left it."""
    op = s["op"]
    if op == "rule_off":
        i, tracker = int(s["index"]), s["tracker"]
        now = f"crowdsentinel_rule({i}, '{tracker}') && isset($config['filter']['rule'][{i}]['disabled'])"
        change = f"unset($config['filter']['rule'][{i}]['disabled']); $crowdsentinel_changed['filter'] = 1"
        what = f"filter rule {i + 1} enabled again"
    elif op == "https":
        now = "($config['system']['webgui']['protocol'] ?? '') === 'https'"
        change = ("$config['system']['webgui']['protocol'] = 'http'; $crowdsentinel_changed['webgui'] = 1; "
                  "$crowdsentinel_changed['filter'] = 1")  # fmt: skip
        what = "web interface over http again"
    elif op == "snmp_off":
        now = "!isset($config['snmpd']['enable'])"
        change, what = "$config['snmpd']['enable'] = true; $crowdsentinel_changed['snmp'] = 1", "SNMP on again"
    else:
        old = s["keyonly"] if s["keyonly"] in KEYONLY else ""
        now = "($config['system']['ssh']['sshdkeyonly'] ?? '') === 'enabled'"
        change = ((f"$config['system']['ssh']['sshdkeyonly'] = '{old}'" if old else "unset($config['system']['ssh']['sshdkeyonly'])")
                  + "; $crowdsentinel_changed['ssh'] = 1")  # fmt: skip
        what = "SSH as before"
    return (f"if (crowdsentinel_receipted({n}) && {now}) {{ {change}; $crowdsentinel_did[{n}] = 1; "
            f"crowdsentinel_report({n}, 'done', '{what}'); }} "
            f"else {{ crowdsentinel_report({n}, 'skipped', 'not as the fix left it'); }}\n")  # fmt: skip


def _saved(n: int, s: dict[str, Any], fixing: bool) -> str:
    """The step's change, read back from the configuration write_config() saved."""
    op, xml = s["op"], "$crowdsentinel_after"
    if op == "rule_off":
        i = int(s["index"])
        rule = f"{xml}->filter->rule[{i}]"
        shut = f"isset({rule}->disabled)"
        state = f"(string){rule}->tracker === '{s['tracker']}' && {'' if fixing else '!'}{shut}"
    elif op == "https":
        state = f"(string){xml}->system->webgui->protocol === '{'https' if fixing else 'http'}'"
    elif op == "snmp_off":
        state = f"{'!' if fixing else ''}isset({xml}->snmpd->enable)"
    else:
        old = s["keyonly"] if s["keyonly"] in KEYONLY else ""
        state = f"(string){xml}->system->ssh->sshdkeyonly === '{'enabled' if fixing else old}'"
    return (f"    if (isset($crowdsentinel_did[{n}]) && !({state})) {{ $crowdsentinel_failed = true; "
            f"crowdsentinel_report({n}, 'failed', 'not in the saved configuration'); }}\n")  # fmt: skip


def scripts(plan_id: str, host: str, items: list[dict[str, Any]]) -> tuple[str, str]:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    numbered = list(enumerate(items, 1))
    fix = [HEAD.format(what="fixes", plan=plan_id, host=name), *(_php_fix(n, s) for n, s in numbered),
           SAVE.format(plan=plan_id, unsaved="crowdsentinel_unreceipt(array_keys($crowdsentinel_did));"),
           *(_saved(n, s, True) for n, s in numbered), TAIL.format(done="host fixes done")]  # fmt: skip
    undo = [HEAD.format(what="undo", plan=plan_id, host=name), *reversed([_php_undo(n, s) for n, s in numbered]),
            SAVE.format(plan=plan_id, unsaved=""), *(_saved(n, s, False) for n, s in numbered),
            UNDONE, TAIL.format(done="undo done")]  # fmt: skip
    return "".join(fix), "".join(undo)


def _facts(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str,
           requests: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:  # fmt: skip
    """{host: (the answers in order, the WAN rule findings the check's own reader gives now), or
    why not}: one read-only run."""
    asking = tuple(h for h in hosts if requests[h.name])
    if not asking:
        return {}
    extravars = {"posture_remediate_requests": {h.name: base64.b64encode(json.dumps(requests[h.name]).encode()).decode()
                                                for h in asking}}  # fmt: skip
    run, _warning = _recorded_run(ctx, selection, CHECK, asking, actor, extravars, identity="patch")
    statuses = {r.host: r.status for r in run.hosts}
    found: dict[str, Any] = {}
    for host in asking:
        outputs = run.outputs.get(host.name) or {}
        try:
            answer = json.loads(str((outputs.get("facts") or {}).get("stdout") or ""))
            facts = pfsense_scanner.parse(str((outputs.get("pfsense") or {}).get("stdout") or ""))
            now = {(f["rule"]["id"], f["package"]["path"]) for f in pfsense_scanner.judge(host.host_id, facts)}
        except (ValueError, RecursionError, TypeError, KeyError, AttributeError, pfsense_scanner.PfsenseError):
            answer, now = None, None
        answers = answer.get("a") if isinstance(answer, dict) else None
        if run.unexpected_hosts or statuses.get(host.name) != "ok" or not isinstance(answers, list) or now is None:
            found[host.name] = "the check did not run, or its answer could not be read"
            continue
        found[host.name] = (answers, now)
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
        got = answers.get(host.name, ([], set()))
        if isinstance(got, str):
            entries.append({**base_entry, "status": "failed", "reasons": [got], "notes": notes, "rules": []})
            continue
        items = steps(wanted_here, got[0], notes, got[1])
        if not items:
            entries.append({**base_entry, "status": "nothing_to_do", "reasons": [], "notes": notes, "rules": []})
            continue
        fix, undo = scripts(plan_id, host.name, items)
        if len(fix.encode()) > MAX_SCRIPT or len(undo.encode()) > MAX_SCRIPT:
            entries.append({**base_entry, "status": "refused", "reasons": [f"the script is over {MAX_SCRIPT} bytes: plan "
                            "fewer findings (--finding)"], "notes": notes, "rules": []})  # fmt: skip
            continue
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
