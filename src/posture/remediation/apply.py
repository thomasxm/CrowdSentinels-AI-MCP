"""`posture remediate apply <plan>`: execute exactly an approved plan.

Refused, with nothing contacted, unless: remediation is enabled with max_fail_percentage; the
plan is `approved` (ledger and signature checked, src/posture/remediation/plans.py) and has never
been started; now is inside a maintenance window and outside every freeze; the scope file is the
one the plan was made under; every ready host is still in scope, runnable (IR holds re-read), the
same host (id and connect target), has its patch identity, and usable health checks (required
for criticality high and critical). The same checks run again before every later batch: a plan
rejected, an approval lapsed, a window closed, a freeze begun, a scope changed or a hold placed
during the apply halts it there.

Hosts go in batches of `remediation.batch_size` (each a ledgered run of remediate_apply.yml as
the patch identity; the batch size is the blast radius the org accepts: the first batch always
runs whole). After each batch posture halts the rest once failed hosts exceed max_fail_percentage
of the hosts tried. A host counts as applied only if the host reports every planned version
installed and its health checks pass before and after; `untouched` needs evidence that the install
never started (a failed pre-check), otherwise a host that did not finish is `unknown` (it may have
changed: verify rescans it). The outcome is written once (apply.json), also when the apply aborts;
a plan is never applied twice (re-plan instead).
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.inventory.models import Host
from src.posture.ledger import append_entry
from src.posture.remediation import plans, windows_apply
from src.posture.remediation.planner import require_policy
from src.posture.remediation.policy import frozen, in_window
from src.posture.service import PostureError, ServiceContext, _recorded_run, _sha256, read_limited

PLAYBOOK = "remediate_apply.yml"
CONFIG_PLAYBOOK = "remediate_config_apply.yml"
WINDOWS_PLAYBOOK = "remediate_windows_apply.yml"  # a `windows` plan (src/posture/remediation/windows_plan.py)
WINFIX_PLAYBOOK = "remediate_windows_fix_apply.yml"  # a `winfix` plan (src/posture/remediation/win_fix.py)
PFSENSE_PLAYBOOK = "remediate_pfsense_apply.yml"  # a `pfsensefix` plan (src/posture/remediation/pfsense_fix.py)
ONBOARD_PLAYBOOK = "onboard_apply.yml"  # an `onboard` plan (src/posture/onboarding.py), as the onboard identity
APPLY_TIMEOUT = 540  # per task (an install), under the run's idle timeout
STRICT_CRITICALITY = ("high", "critical")  # these need health checks
PRE_CHECKS = ("same_pkg_mgr", "health_pre_tcp", "health_pre_systemd", "health_pre_http", "refresh", "preflight",
              "script_matches", "snapshot",
              "preflight_dnf", "preflight_matches")  # fmt: skip
STARTED, OUTCOME, RUNNING_LOCK = "apply-started.json", "apply.json", "apply.lock"


@contextmanager
def _running(ctx: ServiceContext, plan_id: str) -> Iterator[None]:
    """Held for as long as an apply call runs, taken before any check: a second caller is refused
    at once (never queued behind with stale checks), and others can tell a running apply from a
    killed one. The plan id is validated (plans.load) before this is used."""
    fd = os.open(plans.plans_dir(ctx.home) / plan_id / RUNNING_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise PostureError(f"plan {plan_id} is being applied right now: refused") from exc
        yield
    finally:
        os.close(fd)


def in_progress(ctx: ServiceContext, plan_id: str) -> bool:
    try:
        fd = os.open(plans.plans_dir(ctx.home) / plan_id / RUNNING_LOCK, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def _reasons(ctx: ServiceContext, plan_id: str, plan: dict[str, Any], policy: Any) -> list[str]:
    """Why the plan may not be applied (or continued) right now; empty when it may."""
    state = plans.status(ctx.home, plan_id, ctx.now(), policy)
    reasons = []
    if state["state"] != "approved":
        reasons.append(f"plan is {state['state']}" + (f" ({state['problem']})" if state["problem"] else ""))
    elif getattr(policy, "approval_backend", "local") == "itsm_webhook":  # does the ticket still say so?
        from src.posture.remediation import itsm

        if problem := itsm.recheck(ctx, plan_id, "posture"):
            reasons.append(problem)
    if not in_window(ctx.now(), policy.windows):
        reasons.append("outside every remediation.windows maintenance window")
    if reason := frozen(ctx.now(), policy.freeze_periods):
        reasons.append(f"freeze period: {reason}")
    if _sha256(read_limited(ctx.home.scope_file)) != plan["scope_sha256"]:
        reasons.append("the scope changed since the plan was made")
    return reasons


def _gate(ctx: ServiceContext, plan_id: str, config: Any) -> tuple[dict[str, Any], str]:
    """(plan, sha256) if the plan may be applied now, else PostureError naming every reason."""
    require_policy(config)
    plan, digest = plans.load(ctx.home, plan_id)
    reasons = _reasons(ctx, plan_id, plan, config.remediation)
    if (plans.plans_dir(ctx.home) / plan_id / STARTED).exists():
        reasons.append("plan was already applied or attempted: make a new plan")
    if reasons:
        raise PostureError(f"apply of {plan_id} refused: " + "; ".join(reasons))
    return plan, digest


def _host_problem(
    entry: dict[str, Any], host: Host | None, kind: str = "packages", snapshots: Any = None
) -> str | None:
    if host is None:
        return "no longer in scope or not runnable (scope, IR hold, identity): re-plan"
    if host.host_id != entry["host_id"] or host.connect_target != entry["connect_target"]:
        return "is not the host the plan was made for (host id or address changed): re-plan"
    if kind == "onboard":  # the organisation's admin account prepares the host; no service is changed
        return None if host.onboard_user and host.onboard_key else "has no onboard identity any more"
    if kind in ("windows", "winfix"):
        if not host.has_windows_patch_identity:
            return "has no Windows patch identity any more"
    elif not (host.patch_user and host.patch_key):
        return "has no patch identity any more"
    if host.health_problem:
        return host.health_problem
    if (
        snapshots is not None
        and kind
        not in (
            "config",
            "hostfix",
            "rollback",
            "windows",
            "winfix",
        )  # snapshots are for package changes; a rollback takes none
        and host.criticality in snapshots.for_criticality
        and not snapshots.lvm
    ):
        return f"criticality {host.criticality} needs a snapshot before patching (remediation.snapshots.lvm)"
    if host.criticality in STRICT_CRITICALITY and not host.health_checks:
        return f"criticality {host.criticality} needs posture_health_checks"
    return None


def _current(ctx: ServiceContext, plan: dict[str, Any], names: list[str]) -> tuple[Any, dict[str, Host], list[str]]:
    """(selection, {name: host as the inventory has it now}, problems) for these plan hosts."""
    selection = scanning._select(ctx, plan["selector"], frozenset())
    windows, freebsd = plan.get("kind") in ("windows", "winfix"), plan.get("kind") == "pfsensefix"
    runnable, _ = scanning.scan_plan(
        ctx, selection, frozenset(), windows=windows, **({"freebsd": True} if freebsd else {})
    )
    by_name = {h.name: h for h in runnable if h.is_windows == windows and h.is_freebsd == freebsd}  # its own kind only
    entries = {e["name"]: e for e in plan["hosts"]}
    snapshots = load_posture_config(ctx.home).config.remediation.snapshots
    problems = [f"{n} {p}" for n in names if (p := _host_problem(entries[n], by_name.get(n), plan["kind"], snapshots))]
    return selection, by_name, problems


def _installed(stdout: str) -> dict[str, set[str]]:
    """Host-reported `[status] name:arch version` lines -> {name:arch: {versions}}. dpkg lines
    carry the status and count only when fully installed (`ii`); rpm lists every installed version
    of a package such as the kernel. An epoch of 0 is dropped, as the plan writes versions."""
    found: dict[str, set[str]] = {}
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] != "ii":
            continue
        if len(parts) in (2, 3):
            found.setdefault(parts[-2], set()).add(parts[-1].removeprefix("0:"))
    return found


def _expected(entry: dict[str, Any]) -> dict[str, str]:
    changes = entry["transaction"]["upgrades"] + entry["transaction"]["installs"]
    return {f"{c['name']}:{c['arch']}": c["to"].removeprefix("0:") for c in changes}


def _reboot(entry: dict[str, Any], outputs: dict[str, Any]) -> str:
    """required (the host says so) | no (the host's own check says not) | likely (a kernel, libc,
    systemd... was upgraded and the host cannot tell) | unknown. posture never reboots."""
    restarting = (outputs.get("needs_restarting") or {}).get("rc")
    if str((outputs.get("reboot_file") or {}).get("msg")) == "True" or restarting == 1:
        return "required"
    if restarting == 0:
        return "no"
    return "likely" if entry.get("reboot_likely") else "unknown"


def _not_installed(base: dict[str, Any], outputs: dict[str, Any], run_status: str) -> dict[str, Any]:
    """No install result: untouched only with evidence that the install never started."""
    stopped = [name for name in PRE_CHECKS if (outputs.get(name) or {}).get("failed")]
    if stopped:
        why = f"stopped before the install by: {', '.join(stopped)} (package metadata may have been refreshed)"
        if "snapshot" in stopped:
            text = str(outputs["snapshot"].get("stderr") or outputs["snapshot"].get("msg") or "")
            why += ": " + " ".join("".join(c for c in text if c.isprintable() or c.isspace()).split())[:200]
        return {**base, "status": "untouched", "reasons": [why]}
    why = f"the run ended ({run_status}) before posture saw the install result: the host may have changed"
    return {**base, "status": "unknown", "reasons": [why]}


def _host_result(entry: dict[str, Any], outputs: dict[str, Any], run_status: str) -> dict[str, Any]:
    base = {"host": entry["name"], "reboot": _reboot(entry, outputs)}
    install = outputs.get("install_apt") or outputs.get("install_dnf")
    if install is None:
        return _not_installed(base, outputs, run_status)
    expected = _expected(entry)
    installed = _installed(str((outputs.get("installed") or {}).get("stdout") or ""))
    missing = sorted(k for k, v in expected.items() if v not in installed.get(k, set()))
    failed_checks = sorted(
        name for name, out in outputs.items() if name.startswith("health_post") and out.get("failed")
    )
    why = (["install failed"] if install.get("failed") else []) + (
        [f"health check failed: {', '.join(failed_checks)}"] if failed_checks else []
    )
    why += [f"host reports not at the planned version: {', '.join(missing[:8])}"] if missing else []
    why += [f"run: {run_status}"] if run_status != "ok" and not why else []
    snapshot = _snapshot_taken(outputs)
    if why:
        return {**base, "status": "failed", "reasons": why, **snapshot}
    return {**base, "status": "applied", "reasons": [], "installed": len(expected), **snapshot}


def _snapshot_taken(outputs: dict[str, Any]) -> dict[str, str]:
    """`snapshot`: the LVM snapshot taken before the install (vg/lv), to restore or remove."""
    line = next((x for x in str((outputs.get("snapshot") or {}).get("stdout") or "").splitlines()
                 if x.startswith("posture-snapshot ")), "")  # fmt: skip
    match = re.fullmatch(
        r"posture-snapshot (?P<lv>[A-Za-z0-9+_.-]{1,128}/[A-Za-z0-9+_.-]{1,128}) of (?P<of>\S{1,260})", line
    )
    return {"snapshot": match["lv"], "snapshot_of": match["of"]} if match else {}


def _onboard_result(entry: dict[str, Any], outputs: dict[str, Any], run_status: str) -> dict[str, Any]:
    """An onboard plan's host: applied when the approved script ran to its end (exit 0)."""
    base = {"host": entry["name"], "reboot": "no"}
    ran = outputs.get("onboard")
    if ran is None:
        return _not_installed(base, outputs, run_status)
    if ran.get("rc") != 0 or ran.get("failed") or "posture: onboarded" not in str(ran.get("stdout") or ""):
        why = " ".join(str(ran.get("stderr") or ran.get("msg") or "").split())[:300]
        return {**base, "status": "failed", "reasons": [f"the script exited {ran.get('rc')}: {why}"]}
    return {**base, "status": "applied", "reasons": [], "changes": entry.get("changes", [])}


def _config_result(entry: dict[str, Any], outputs: dict[str, Any], run_status: str) -> dict[str, Any]:
    """A config plan's host: applied when the approved script ran to exit 0 with health intact."""
    base = {"host": entry["name"], "reboot": "unknown"}
    fix = outputs.get("fix")
    if fix is None:
        return _not_installed(base, outputs, run_status)
    failed_checks = sorted(n for n, out in outputs.items() if n.startswith("health_post") and out.get("failed"))
    why = (
        [f"the script exited {fix.get('rc')} (post-change health checks were not run; verify rescans)"]
        if fix.get("rc") != 0 or fix.get("failed")
        else []
    )
    why += [f"health check failed: {', '.join(failed_checks)}"] if failed_checks else []
    why += [f"run: {run_status}"] if run_status != "ok" and not why else []
    if why:
        return {**base, "status": "failed", "reasons": why}
    return {**base, "status": "applied", "reasons": [], "installed": len(entry.get("rules", []))}


def _batch_run(
    entries: list[dict[str, Any]],
    hosts: dict[str, Host],
    kind: str,
    plan_id: str = "",
    snapshots: Any = None,
    ctx: Any = None,
    plan: dict[str, Any] | None = None,
) -> tuple[str, dict, dict]:
    """(playbook, extravars, input files) for one batch of a plan of this kind."""
    if kind == "windows":
        from src.posture.remediation import windows_apply

        return windows_apply.batch(ctx, plan or {}, entries)
    if kind == "pfsensefix":  # the approved PHP, run by the host's own PHP as the patch identity
        scripts = {e["name"]: {"base64": base64.b64encode(e["script"].encode()).decode(), "sha256": e["script_sha256"]}
                   for e in entries}  # fmt: skip
        return PFSENSE_PLAYBOOK, {"posture_remediate_scripts": scripts}, {}
    if kind == "winfix":  # the approved PowerShell, run as the Windows patch identity
        sha256 = {"posture_remediate_script_sha256": {e["name"]: e["script_sha256"] for e in entries}}
        return WINFIX_PLAYBOOK, sha256, {f"{e['name']}.ps1": e["script"].encode() for e in entries}
    if kind == "onboard":
        content = {e["name"]: e["benchmark"] for e in entries if e.get("benchmark")}
        extravars: dict[str, Any] = {
            "posture_onboarding_script_sha256": {e["name"]: e["script_sha256"] for e in entries},
            "posture_onboarding_benchmark": {host: bench["name"] for host, bench in content.items()},
        }
        inputs = {f"{e['name']}.sh": e["script"].encode() for e in entries}
        return ONBOARD_PLAYBOOK, extravars, inputs | _benchmark_inputs(ctx, list(content.values()))
    if kind not in ("config", "hostfix"):  # both run their approved script with remediate_config_apply.yml
        return PLAYBOOK, _batch_extravars(entries, hosts, kind == "rollback", plan_id, snapshots), {}
    extravars = {
        "posture_remediate_script_sha256": {e["name"]: e["script_sha256"] for e in entries},
        "posture_remediate_health": {e["name"]: [list(c) for c in hosts[e["name"]].health_checks] for e in entries},
        "posture_remediate_timeout": APPLY_TIMEOUT,
    }
    return CONFIG_PLAYBOOK, extravars, {f"{e['name']}.sh": e["script"].encode() for e in entries}


def _benchmark_inputs(ctx: Any, wanted: list[dict[str, Any]]) -> dict[str, bytes]:
    """The approved plan's benchmark datastreams, from posture's pinned release, each exactly the
    one approved (its SHA-256 in the plan; the host's script checks it again)."""
    if not wanted:
        return {}
    from src.posture.benchmark import PACK
    from src.posture.service import content_store

    store = content_store(ctx)
    found: dict[str, bytes] = {}
    for bench in wanted:
        data = found.get(bench["name"]) or store.member(PACK, bench["name"])
        if hashlib.sha256(data).hexdigest() != bench["sha256"]:
            raise PostureError(f"posture's pinned {bench['name']} is not the one the plan approved: make a new plan")
        found[bench["name"]] = data
    return found


def _snapshots(
    entries: list[dict[str, Any]], hosts: dict[str, Host], plan_id: str, policy: Any
) -> dict[str, dict[str, str]]:
    """The hosts that get an LVM snapshot before any package changes, and its name and size."""
    if policy is None or not policy.lvm:
        return {}
    name = "posture-" + re.sub(r"[^0-9a-z]", "", plan_id.lower().removeprefix("plan-"))[:40]  # the plan's run id
    return {e["name"]: {"name": name, "size": policy.size, "mount": policy.mount}
            for e in entries if hosts[e["name"]].criticality in policy.for_criticality}  # fmt: skip


def _batch_extravars(entries: list[dict[str, Any]], hosts: dict[str, Host], downgrade: bool = False,
                     plan_id: str = "", snapshots: Any = None) -> dict[str, Any]:  # fmt: skip
    return {
        "posture_remediate_snapshot": _snapshots(entries, hosts, plan_id, snapshots) if not downgrade else {},
        "posture_remediate_downgrade": downgrade,  # only a rollback plan (its kind is in the approved hash)
        "posture_remediate_apply": {e["name"]: e["apply"] for e in entries},
        "posture_remediate_names": {e["name"]: sorted({k.split(":")[0] for k in _expected(e)}) for e in entries},
        "posture_remediate_count": {e["name"]: len(_expected(e)) for e in entries},
        "posture_remediate_pkg_mgr": {e["name"]: e["pkg_mgr"] for e in entries},
        "posture_remediate_health": {e["name"]: [list(c) for c in hosts[e["name"]].health_checks] for e in entries},
        "posture_remediate_timeout": APPLY_TIMEOUT,
    }


def _start(ctx: ServiceContext, plan_id: str, digest: str, actor: str, names: list[str]) -> None:
    """Take the plan's one-time lock (O_EXCL), then record the start: a concurrent apply loses
    before it writes anything, and a lock without a ledger entry fails closed (never retried)."""
    started = {"plan_id": plan_id, "sha256": digest, "by": actor, "at": ctx.now().isoformat(), "hosts": names}
    plans._write_once(plans.plans_dir(ctx.home) / plan_id / STARTED, plans.canonical(started))
    append_entry(ctx.home.ledger_file, actor=actor, action="apply_started", subject=plan_id, detail=started)


def _winfix_result(entry: dict[str, Any], outputs: dict[str, Any], run_status: str) -> dict[str, Any]:
    """A Windows host-fix plan's host: applied when the approved script ran to its end."""
    base = {"host": entry["name"], "reboot": "no"}
    matched, fix = outputs.get("script_matches"), outputs.get("fix")
    if fix is None:
        why = "the approved script did not reach the host intact" if matched is None or matched.get("failed") else (
            f"the run ended ({run_status}) before the script ran")  # fmt: skip
        return {**base, "status": "untouched" if matched is None or matched.get("failed") else "unknown",
                "reasons": [why]}  # fmt: skip
    said = str(fix.get("stdout") or "")
    lines = [line.removeprefix("posture: ")[:200] for line in said.splitlines() if line.startswith("posture: ")]
    failed = [line for line in lines if " failed " in line][:20]
    skipped = [line for line in lines if " skipped " in line][:20]
    done = sum(1 for line in lines if " done " in line)
    if fix.get("rc") != 0 or not any(line in ("host fixes done", "undo done") for line in lines):
        return {**base, "status": "failed", "reasons": failed or [f"the script exited {fix.get('rc')}"],
                "skipped": skipped, "installed": done}  # fmt: skip
    return {**base, "status": "applied", "reasons": [], "skipped": skipped, "installed": done}


JUDGES = {"config": _config_result, "hostfix": _config_result, "onboard": _onboard_result,
          "windows": windows_apply.result, "winfix": _winfix_result, "pfsensefix": _winfix_result}  # fmt: skip


def _batches(ctx: ServiceContext, plan: dict[str, Any], hosts: tuple[Host, ...], actor: str, state: dict) -> None:
    """Run the batches, appending to state["results"] / state["runs"]; sets state["halted"]."""
    config = load_posture_config(ctx.home).config
    policy, entries = config.remediation, {e["name"]: e for e in plan["hosts"]}
    limit, names = int(policy.max_fail_percentage or 0), [h.name for h in hosts]
    for start in range(0, len(names), policy.batch_size):
        batch_names = names[start : start + policy.batch_size]
        if start:  # everything checked at the gate is checked again before each later batch
            selection, current, problems = _current(ctx, plan, batch_names)
            problems = _reasons(ctx, plan["plan_id"], plan, policy) + problems
            if problems:
                state["halted"] = "re-check before the next batch failed: " + "; ".join(problems)
                return
        else:
            selection, current = state["selection"], state["hosts"]
        batch = tuple(current[n] for n in batch_names)
        playbook, extravars, inputs = _batch_run([entries[n] for n in batch_names], current, plan["kind"], plan["plan_id"],
                                                 policy.snapshots, ctx, plan)  # fmt: skip
        identity = {"onboard": "onboard", "windows": "winpatch", "winfix": "winpatch"}.get(plan["kind"], "patch")
        timeouts = windows_apply.RUN_TIMEOUTS if plan["kind"] == "windows" else None
        outcome, warning = _recorded_run(
            ctx, selection, playbook, batch, actor, extravars, identity=identity, inputs=inputs, timeouts=timeouts
        )
        judge = JUDGES.get(plan["kind"], _host_result)
        state["runs"].append({"run_id": outcome.run_id, "hosts": batch_names, "warning": warning})
        statuses = {r.host: r.status for r in outcome.hosts}
        for name in batch_names:
            state["results"].append(judge(entries[name], outcome.outputs.get(name, {}), statuses.get(name, "missing")))
        failed = sum(1 for r in state["results"] if r["status"] != "applied")
        if failed * 100 > limit * len(state["results"]):
            state["halted"] = f"{failed} of {len(state['results'])} hosts failed (over max_fail_percentage {limit})"
            return


def apply_plan(
    ctx: ServiceContext,
    plan_id: str,
    actor: str,
    interactive_confirm: Any | None = None,
) -> dict[str, Any]:
    """Apply an approved plan. `interactive_confirm`, if set, is called once per ready host
    with the plan entry; it returns 'yes' (apply this host), 'no' (skip it this run, plan stays
    open) or 'quit' (abort before any host is touched). CLI-only (TTY); no MCP path."""
    config = load_posture_config(ctx.home).config
    require_policy(config)
    document, _ = plans.load(ctx.home, plan_id)  # validates the id before any path under it is used
    if config.remediation.rings and document.get("kind") != "onboard":  # onboarding changes no service: no rings
        if interactive_confirm is not None:
            raise PostureError("interactive apply is not supported with rings configured (rings decide batching)")
        from src.posture.remediation.rings import apply_next_ring

        return apply_next_ring(ctx, plan_id, actor, config)
    with _running(ctx, plan_id):
        plan, digest = _gate(ctx, plan_id, config)
        ready = [e["name"] for e in plan["hosts"] if e["status"] == "ready"]
        if interactive_confirm is not None:
            ready_entries = {e["name"]: e for e in plan["hosts"] if e["status"] == "ready"}
            confirmed: list[str] = []
            for name in ready:
                answer = interactive_confirm(ready_entries[name])
                if answer == "yes":
                    confirmed.append(name)
                elif answer == "quit":
                    raise PostureError(f"apply of {plan_id} aborted at {name}: no host was touched")
                # 'no' / anything else: skip this host; the plan stays ready for the next apply
            ready = confirmed
        if not ready:
            raise PostureError(f"plan {plan_id} has no ready host")
        selection, current, problems = _current(ctx, plan, ready)
        if problems:
            raise PostureError(f"apply of {plan_id} refused, nothing contacted: " + "; ".join(problems))
        hosts = tuple(current[n] for n in ready)
        _start(ctx, plan_id, digest, actor, ready)
        state: dict[str, Any] = {"results": [], "runs": [], "halted": None, "selection": selection, "hosts": current}
        try:
            _batches(ctx, plan, hosts, actor, state)
        except BaseException as exc:  # record what is known, also on Ctrl-C, then let it propagate
            state["halted"] = f"aborted: {type(exc).__name__}: {' '.join(str(exc).split())[:200]}"
            raise
        finally:
            record = _finish(ctx, plan_id, digest, actor, ready, state)
    note = []
    if config.remediation.batch_size >= len(hosts) > 1:
        note = ["batch_size covers every host: max_fail_percentage could not stop anything (one batch)"]
    return {**record, "status": "halted" if state["halted"] else "finished", "notes": note}


def _finish(ctx: ServiceContext, plan_id: str, digest: str, actor: str, names: list[str], state: dict) -> dict:
    tried = {r["host"] for r in state["results"]}
    results = state["results"] + [
        {"host": name, "status": "not_started", "reasons": ["halted"], "reboot": "no"}
        for name in names
        if name not in tried
    ]
    record = {"plan_id": plan_id, "sha256": digest, "finished_at": ctx.now().isoformat(), "halted": state["halted"],
              "runs": state["runs"], "hosts": results, "reported_by": "the hosts (versions and health as they report them)"}  # fmt: skip
    plans._write_once(plans.plans_dir(ctx.home) / plan_id / OUTCOME, plans.canonical(record))
    summary = {
        "halted": state["halted"],
        "hosts": {r["host"]: r["status"] for r in results},
        "runs": [r["run_id"] for r in state["runs"]],
    }
    append_entry(ctx.home.ledger_file, actor=actor, action="apply_finished", subject=plan_id, detail=summary)
    return record


def applied(ctx: ServiceContext, plan_id: str) -> dict[str, Any] | None:
    """The stored apply outcome of a plan; if the apply was killed before it could write one,
    every host it started on as `unknown` (it may have changed)."""
    folder = plans.plans_dir(ctx.home) / plan_id
    try:
        return json.loads(plans._read(folder / OUTCOME))
    except FileNotFoundError:
        pass
    try:
        started = json.loads(plans._read(folder / STARTED))
    except FileNotFoundError:
        return None
    label = "the hosts (versions and health as they report them)"
    if not in_progress(ctx, plan_id):
        from src.posture.remediation.rings import rollout

        between_rings = rollout(ctx, plan_id)
        if between_rings is not None and not in_progress(ctx, plan_id):  # a ring may have started meanwhile
            return between_rings
    if in_progress(ctx, plan_id):
        running = [{"host": n, "status": "in_progress", "reasons": []} for n in started["hosts"]]
        return {"plan_id": plan_id, "halted": None, "in_progress": True, "hosts": running, "reported_by": label}
    hosts = [
        {"host": n, "status": "unknown", "reasons": ["the apply did not record its end"]} for n in started["hosts"]
    ]
    return {"plan_id": plan_id, "halted": "killed: no outcome recorded", "hosts": hosts, "reported_by": label}
