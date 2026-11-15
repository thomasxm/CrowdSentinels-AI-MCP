"""Table and summary output for `posture remediate` (json is rendered generically)."""

from __future__ import annotations

from typing import Any


def _helpers() -> tuple[Any, Any]:
    from src.posture.output import _key_values, _table

    return _table, _key_values


def _host_rows(plan: dict[str, Any]) -> list[tuple]:
    rows = []
    for host in plan.get("hosts", []):
        changes = host.get("transaction") or {}
        upgrades = len(changes.get("upgrades", [])) + len(changes.get("installs", [])) + len(host.get("rules", []))
        why = "; ".join(host.get("reasons", []) + host.get("notes", []))
        reboot = "pending" if host.get("reboot_pending") else ("likely" if host.get("reboot_likely") else "-")
        rows.append(
            (host["status"].upper(), host["name"], host.get("os", "-"), upgrades, len(host["findings"]), reboot, why)
        )
    return rows


def _plan_table(data: dict[str, Any]) -> str:
    table, _ = _helpers()
    lines = []
    if data.get("plan"):
        cols = ("STATUS", "HOST", "OS", "PACKAGES", "FINDINGS", "REBOOT", "DETAIL")
        lines.append(table(cols, _host_rows(data["plan"])))
    lines += [f"[{r['status']}] {r['host']}: {r.get('detail')}" for r in data.get("not_planned", [])]
    lines += [f"[refused] {r.get('name')}: {', '.join(r['reasons'])}" for r in data.get("refused", [])]
    lines.append(f"plan: {data.get('plan_id') or '-'} ({data['status']})")
    if data.get("sha256"):
        lines.append(f"sha256: {data['sha256']}")
        lines.append(
            f"approve (a human, on the controller): crowdsentinel posture remediate approve {data['plan_id']} --sha256 <sha256>"
        )
    return "\n".join(lines + ([f"WARNING: {data['warning']}"] if data.get("warning") else []))


def _plan_summary(data: dict[str, Any]) -> str:
    lines = [f"{data['selector']}: {data['status']}" + (f" -> {data['plan_id']}" if data.get("plan_id") else "")]
    for host in (data.get("plan") or {}).get("hosts", []):
        apply = host.get("apply", [])
        detail = ", ".join(apply[:6]) + (f" (+{len(apply) - 6})" if len(apply) > 6 else "") or "; ".join(
            host["reasons"]
        )
        lines.append(f"  [{host['status']}] {host['name']}: {detail}")
    lines += [f"  [{r['status']}] {r['host']}: {r.get('detail')}" for r in data.get("not_planned", [])]
    return "\n".join(lines + ([f"  sha256 {data['sha256']}"] if data.get("sha256") else []))


def _list_table(data: dict[str, Any]) -> str:
    table, _ = _helpers()
    rows = [
        (
            p["state"].upper(),
            p["plan_id"],
            ",".join(p["ready_hosts"]) or "-",
            p["packages"],
            p["expires_at"][:16],
            p["sha256"][:12],
        )
        for p in data["plans"]
    ]
    out = table(("STATE", "PLAN", "READY HOSTS", "PACKAGES", "EXPIRES", "SHA256"), rows)
    return "\n".join([out, *[f"problem: {p}" for p in data["problems"]]])


def _list_summary(data: dict[str, Any]) -> str:
    states: dict[str, int] = {}
    for p in data["plans"]:
        states[p["state"]] = states.get(p["state"], 0) + 1
    head = f"{len(data['plans'])} plan(s): " + (", ".join(f"{n} {s}" for s, n in sorted(states.items())) or "none")
    return "\n".join(
        [head, *[f"  {p['plan_id']} {p['state']} ({', '.join(p['ready_hosts']) or '-'})" for p in data["plans"]]]
    )


def _show_table(data: dict[str, Any]) -> str:
    table, key_values = _helpers()
    head = key_values(
        [
            (k, str(data[k]))
            for k in ("plan_id", "state", "sha256", "created_by", "created_at", "expires_at", "selector")
        ]
    )
    hosts = table(("STATUS", "HOST", "OS", "PACKAGES", "FINDINGS", "REBOOT", "DETAIL"), _host_rows(data["plan"]))
    apply = [f"  {h['name']}: {' '.join(h.get('apply', []))}" for h in data["plan"]["hosts"] if h.get("apply")]
    apply += [f"  {h['name']}: bash script {h['script_sha256'][:12]} fixing {', '.join(h['rules'])} (full text: -o json)"
              for h in data["plan"]["hosts"] if h.get("script")]  # fmt: skip
    return "\n".join([head, hosts, "exact packages to install:", *apply] if apply else [head, hosts])


def _show_summary(data: dict[str, Any]) -> str:
    ready = ", ".join(data["ready_hosts"]) or "none"
    return f"{data['plan_id']}: {data['state']}; ready hosts {ready}; {data['packages']} package versions; sha256 {data['sha256']}"


def _decision(data: dict[str, Any]) -> str:
    record = data.get("approval") or data.get("rejection") or {}
    until = f" until {record['expires_at']}" if record.get("expires_at") else ""
    return f"{data['plan_id']}: {data['state']} by {record.get('approver') or record.get('by')}{until} (sha256 {data['sha256']})"


def _apply_table(data: dict[str, Any]) -> str:
    table, _ = _helpers()
    rows = [
        (
            h["status"].upper(),
            h["host"],
            h.get("installed", "-"),
            h.get("reboot", "-"),
            "; ".join(h["reasons"]),
        )
        for h in data["hosts"]
    ]
    lines = [table(("RESULT", "HOST", "PACKAGES", "REBOOT", "DETAIL"), rows)]
    lines.append(f"{data['plan_id']}: {data['status']}" + (f" ({data['halted']})" if data.get("halted") else ""))
    if data.get("next_ring"):
        lines.append(f"ring {data['ring']} done; next ring {data['next_ring']} not before {data['not_before']}")
    lines.append("runs: " + ", ".join(r["run_id"] for r in data["runs"]))
    lines.append(
        f"versions and health as the hosts report them; {'; '.join(data.get('notes') or []) or 'verify rescans'}"
    )
    return "\n".join(lines + [f"next: crowdsentinel posture remediate verify {data['plan_id']}"])


def _apply_summary(data: dict[str, Any]) -> str:
    counts: dict[str, int] = {}
    for host in data["hosts"]:
        counts[host["status"]] = counts.get(host["status"], 0) + 1
    head = f"{data['plan_id']}: {data['status']}; " + ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))
    if data.get("next_ring"):
        head += f"; next ring {data['next_ring']} not before {data['not_before']}"
    reboot = [f"{h['host']} ({h['reboot']})" for h in data["hosts"] if h.get("reboot") in {"required", "likely"}]
    return "\n".join([head] + ([f"  reboot (posture never reboots): {', '.join(reboot)}"] if reboot else []))


def _verify_table(data: dict[str, Any]) -> str:
    table, _ = _helpers()
    rows = [
        (h["host"], "yes" if h["scanned"] else "partial", h["findings"], h["states"].get("fixed", 0),
         ", ".join(f"{n} {s}" for s, n in sorted(h["states"].items())), " ".join(h["still_open"][:6]))
        for h in data["hosts"]
    ]  # fmt: skip
    out = table(("HOST", "RESCANNED", "ADDRESSED", "FIXED", "STATES", "STILL OPEN"), rows)
    problems = [f"{h['host']}: {h['scan_detail']}" for h in data["hosts"] if h.get("scan_detail")]
    tail = f"{data['plan_id']}: {data['status']} ({data['fixed']} of {data['addressed']} findings fixed)"
    return "\n".join([out, *problems, tail])


def _verify_summary(data: dict[str, Any]) -> str:
    return f"{data['plan_id']}: {data['status']}, {data['fixed']} of {data['addressed']} addressed findings fixed"


def _requests_table(data: dict[str, Any]) -> str:
    rows = [(r["request_id"], r["action"], r["subject"], r["requested_by"], r["valid_until"],
             "yes" if r["signed"] else "no") for r in data["requests"]]  # fmt: skip
    if not rows:
        return "No approval requests waiting."
    table, _ = _helpers()
    return table(("REQUEST", "ACTION", "SUBJECT", "REQUESTED BY", "VALID UNTIL", "SIGNED"), rows)


def _requests_summary(data: dict[str, Any]) -> str:
    waiting = [r for r in data["requests"] if not r["signed"]]
    return f"{len(data['requests'])} approval requests ({len(waiting)} waiting for a signature)"


def _signed(data: dict[str, Any]) -> str:
    return (f"signed {data['request_id']} ({data['action']} {data['subject']}) as {data['signer']}: "
            "the client can now approve it")  # fmt: skip


RENDERERS = {
    "remediate_apply": {"table": _apply_table, "summary": _apply_summary},
    "remediate_verify": {"table": _verify_table, "summary": _verify_summary},
    "remediate_plan": {"table": _plan_table, "summary": _plan_summary},
    "remediate_list": {"table": _list_table, "summary": _list_summary},
    "remediate_show": {"table": _show_table, "summary": _show_summary},
    "remediate_decision": {"table": _decision, "summary": _decision},
    "remediate_requests": {"table": _requests_table, "summary": _requests_summary},
    "remediate_signed": {"table": _signed, "summary": _signed},
}
