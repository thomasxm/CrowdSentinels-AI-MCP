"""`posture remediate plan --layer config`: a plan that fixes failed OpenSCAP rules (plan §10.6).

Per host: the active `config` findings (scanner openscap) give the profile and the failed rules.
remediate_config_check.yml (patch identity, changes nothing) has the host's OpenSCAP generate the
bash remediation for that profile; posture keeps only the blocks of the failed rules, verbatim,
in rule order, and stores the script in the plan: the approver reads exactly what will run, and
its sha256 is inside the plan hash. Rules with no generated fix are listed. Bash, not Ansible:
a playbook from the host would be evaluated on the controller (lookups, templating).

The generated script is host-derived text: it is never executed or templated on the controller
(apply copies it verbatim, src/posture/executors/runner.py `inputs`).
"""

from __future__ import annotations

import hashlib
import re
import shutil
from datetime import timedelta
from pathlib import Path
from typing import Any

from src.posture import scanning
from src.posture.benchmark import DATASTREAMS
from src.posture.config.loader import load_posture_config
from src.posture.executors.runner import INPUT_NAME
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.inventory.models import Host
from src.posture.remediation import plans
from src.posture.remediation.planner import Criteria, _unrun, require_policy
from src.posture.scanners.benchmark import PROFILE_PREFIX, RULE_ID, RULE_PREFIX
from src.posture.service import ServiceContext, _recorded_run, _sha256, findings_query, read_limited

PLAYBOOK = "remediate_config_check.yml"
CHECK_TIMEOUT = 300
MAX_GENERATED_BYTES = 8 << 20  # the whole profile's remediation (RHEL 9 CIS L1: 476 kB)
MAX_SCRIPT_BYTES = 1 << 20
MAX_PLAN_SCRIPTS = 12 << 20  # all hosts' scripts together, under the plan store's 16 MB
_BEGIN = re.compile(rf"# BEGIN fix \([0-9]+ / [0-9]+\) for '{re.escape(RULE_PREFIX)}({RULE_ID.pattern})'")
_PROFILE = re.compile(r"[a-z0-9_]{1,50}")


def blocks(script: str) -> tuple[dict[str, str], set[str]]:
    """({rule id: its fix block, verbatim}, rules whose block is unusable: unclosed, holding another
    BEGIN, or given twice). Lines split on "\n" only, as bash reads them."""
    found: dict[str, str] = {}
    broken: set[str] = set()
    lines, index = script.split("\n"), 0
    while index < len(lines):
        start = _BEGIN.fullmatch(lines[index])
        if not start:
            index += 1
            continue
        rule, end_marker = start[1], f") # END fix for '{RULE_PREFIX}{start[1]}'"
        end = next((i for i in range(index + 1, len(lines)) if lines[i] == end_marker), None)
        nested = end is not None and any(_BEGIN.fullmatch(line) for line in lines[index + 1 : end])
        if end is None or nested or rule in found:
            broken.add(rule)
            index += 1
            continue
        found[rule] = "\n".join(lines[index : end + 1])
        index = end + 1
    return {r: b for r, b in found.items() if r not in broken}, broken


def script_for(fixes: dict[str, str], rules: list[str], profile: str) -> str:
    """The failed rules' blocks, each followed by a check of its exit status (oscap's script has no
    `set -e` and returns only its last command's): the script exits 1 naming every block that failed."""
    header = (
        "#!/bin/bash\n"
        f"# crowdsentinel posture: OpenSCAP remediation for {len(rules)} failed rule(s) of profile {profile},\n"
        "# generated on this host by `oscap xccdf generate fix --fix-type bash`, failed rules only.\n"
        "posture_failed=\n"
    )
    body = "".join(f'{fixes[rule]}\n[ $? -eq 0 ] || posture_failed="$posture_failed {rule}"\n' for rule in rules)
    footer = 'if [ -n "$posture_failed" ]; then echo "posture: fixes that failed:$posture_failed" >&2; exit 1; fi\n'
    return header + body + footer


PRINTABLE = re.compile(r"[\t\n\x20-\x7e]*")  # what a person can read reliably: no control, bidi or lookalikes


def _failed(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, dict[str, Any]]:
    """{host_id: {profile, rules: {rule id: [fingerprints]}}} from active config findings."""
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, dict[str, Any]] = {}
    offset = 0
    while by_id:
        filters = Filters(hosts=tuple(by_id), layers=("config",), states=ACTIVE_STATES, scanner="openscap",
                          severities=criteria.severities, limit=500, offset=offset)  # fmt: skip
        page = findings_query(ctx, filters)
        for finding in page["findings"]:
            rule, fingerprint = finding.get("rule") or {}, finding["posture"]["fingerprint"]
            host_id = str((finding.get("host") or {}).get("id") or "").lower()
            profile, rule_id = str(rule.get("ruleset") or ""), str(rule.get("id") or "")
            wanted = not criteria.fingerprints or any(fingerprint.startswith(p) for p in criteria.fingerprints)
            if host_id in by_id and wanted and _PROFILE.fullmatch(profile) and RULE_ID.fullmatch(rule_id):
                entry = found.setdefault(host_id, {"profiles": {}})
                entry["profiles"].setdefault(profile, {}).setdefault(rule_id, []).append(fingerprint)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    result = {}
    for host_id, entry in found.items():  # one profile per plan host: the one with most failures
        profile, rules = max(entry["profiles"].items(), key=lambda item: (len(item[1]), item[0]))
        result[host_id] = {"profile": profile, "rules": {r: sorted(fps) for r, fps in sorted(rules.items())}}
    return result


def _generated(collected: Path, host: Host) -> str | None:
    path = collected / host.name / "fix.sh"
    if not path.is_file() or path.stat().st_size > MAX_GENERATED_BYTES:
        return None
    return path.read_bytes().decode("utf-8", errors="replace")


def _entry(host: Host, outputs: dict[str, Any], wanted: dict[str, Any], generated_text: str | None) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target,
                             "ring": host.ring, "profile": wanted["profile"], "requested": sorted(wanted["rules"]),
                             "findings": [], "reasons": [], "notes": []}  # fmt: skip
    if str((outputs.get("become") or {}).get("stdout") or "").strip() != "0":
        entry["reasons"].append("the patch identity could not become root with `sudo -n` (NOPASSWD sudo needed)")
    generated = outputs.get("fix") or {}
    if generated.get("rc") != 0 or generated_text is None:
        entry["reasons"].append("the host's OpenSCAP could not generate the remediation (content or profile missing)")
    fixes, broken = blocks(generated_text or "")
    rules = [r for r in sorted(wanted["rules"]) if r in fixes]
    missing = [r for r in sorted(wanted["rules"]) if r not in fixes and r not in broken]
    unusable = sorted(r for r in wanted["rules"] if r in broken)
    entry["notes"] += [f"no automated fix for: {', '.join(missing)}"] if missing else []
    entry["reasons"] += (
        [f"fix blocks unusable (unclosed, nested or repeated): {', '.join(unusable)}"] if unusable else []
    )
    if not INPUT_NAME.fullmatch(f"{host.name}.sh"):
        entry["reasons"].append("the host name cannot name the script file (letters, digits, `._-`)")
    if rules and not entry["reasons"]:
        script = script_for(fixes, rules, wanted["profile"])
        if len(script.encode()) > MAX_SCRIPT_BYTES:
            entry["reasons"].append(f"the script is over {MAX_SCRIPT_BYTES} bytes")
        elif not PRINTABLE.fullmatch(script):
            entry["reasons"].append("the script has characters other than printable ASCII: refused (review by hand)")
        else:
            entry.update(rules=rules, script=script, script_sha256=hashlib.sha256(script.encode()).hexdigest())
            entry["findings"] = sorted(f for r in rules for f in wanted["rules"][r])
    entry["status"] = "refused" if entry["reasons"] else ("ready" if entry.get("script") else "nothing_to_do")
    return entry


def make_config_plan(
    ctx: ServiceContext, selector: str, actor: str, criteria: Criteria, acknowledged: frozenset[str] = frozenset()
) -> dict[str, Any]:
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    posix, rows = scanning.scan_plan(ctx, selection, acknowledged)
    ids = [h.host_id.lower() for h in posix]
    with_identity = tuple(h for h in posix if h.patch_user and h.patch_key and ids.count(h.host_id.lower()) == 1)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no patch identity, or host_id not unique"}
             for h in posix if h not in with_identity]  # fmt: skip
    failed = _failed(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in failed)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no failed OpenSCAP rule selected"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    extravars = {
        "posture_remediate_profile": {h.name: PROFILE_PREFIX + failed[h.host_id.lower()]["profile"] for h in hosts},
        "posture_remediate_datastreams": DATASTREAMS,
        "posture_remediate_timeout": CHECK_TIMEOUT,
        "posture_remediate_max_bytes": MAX_GENERATED_BYTES,
    }
    run, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, identity="patch")
    collected = ctx.home.runs_dir / run.run_id / "collected"
    statuses = {r.host: r for r in run.hosts}
    entries, budget = [], MAX_PLAN_SCRIPTS
    for host in hosts:
        wanted, result = failed[host.host_id.lower()], statuses.get(host.name)
        if run.unexpected_hosts or run.status == "scope_violation" or result is None or result.status != "ok":
            why = "the check run touched hosts outside the selection" if run.unexpected_hosts else "not run"
            entries.append({**_unrun(host, {"packages": [], "findings": []}, "failed", (result.detail if result else None) or why),
                            "profile": wanted["profile"]})  # fmt: skip
        else:
            entry = _entry(host, run.outputs.get(host.name, {}), wanted, _generated(collected, host))
            if entry.get("script") and (budget := budget - len(entry["script"])) < 0:
                entry.update(
                    status="refused", script=None, reasons=["the plan's script budget is used up: plan fewer hosts"]
                )
            entries.append(entry)
    shutil.rmtree(collected, ignore_errors=True)  # host-derived; the plan keeps only the selected blocks
    now, policy = ctx.now(), config.remediation
    plan = {
        "plan_version": 1, "plan_id": f"plan-{run.run_id}", "kind": "config", "mode": "openscap-bash",
        "created_at": now.isoformat(), "created_by": actor,
        "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "check_run_id": run.run_id, "criteria": criteria.to_dict(),
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": policy.reboot}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, plan, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan["plan_id"], "sha256": digest, "status": status, "warning": warning, "plan": plan}
