"""Table and summary output for `posture remediate` (json is rendered generically)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


def printable(text: str) -> str:
    """One line as a terminal should show it: anything but printable ASCII escaped (control,
    C1 and bidirectional characters cannot move the cursor or reorder what a person reads)."""
    return "".join(c if c == "\t" or " " <= c <= "~" else ascii(c)[1:-1] for c in text)


def _helpers() -> tuple[Any, Any]:
    from src.posture.output import _key_values, _table

    return _table, _key_values


_LANGUAGE = {"winfix": "PowerShell script", "pfsensefix": "PHP script"}  # every other script plan is a shell script


def _language(script: str, kind: str | None = None) -> str:
    """What the approver is about to sign: the plan kind's language, else the interpreter the script names."""
    if kind in _LANGUAGE:
        return _LANGUAGE[kind]
    words = ((script.strip().splitlines() or [""])[0].removeprefix("#!")).split()
    program = (words[1] if len(words) > 1 and words[0].endswith("/env") else words[0]) if words else ""
    return f"{program.rsplit('/', 1)[-1]} script" if program else "script"


def _host_rows(plan: dict[str, Any]) -> list[tuple]:
    rows = []
    for host in plan.get("hosts", []):
        changes = host.get("transaction") or {}
        upgrades = (len(changes.get("upgrades", [])) + len(changes.get("installs", [])) + len(host.get("rules", []))
                    + len(host.get("changes", [])) + (1 if host.get("kb") else 0))  # fmt: skip
        why = "; ".join(host.get("reasons", []) + host.get("notes", []) + host.get("warnings", []))
        reboot = "pending" if host.get("reboot_pending") else ("likely" if host.get("reboot_likely") else "-")
        rows.append(
            (
                host["status"].upper(),
                host["name"],
                host.get("os", "-"),
                upgrades,
                len(host.get("findings", [])),
                reboot,
                why,
            )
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
    kind = data["plan"].get("kind")
    apply = [f"  {h['name']}: {' '.join(h.get('apply', []))}" for h in data["plan"]["hosts"] if h.get("apply")]
    apply += [f"  {h['name']}: {_language(h['script'], kind)} {h['script_sha256'][:12]}"
              + (f" fixing {', '.join(h['rules'])}" if h.get("rules") else "") + " (full text: show --script HOST)"
              for h in data["plan"]["hosts"] if h.get("script")]  # fmt: skip
    if kind == "windows":
        return "\n".join([head, hosts, "Windows update to install:", *_windows_lines(data["plan"])])
    heading = "exact packages to install:" if kind in ("packages", "rollback", None) else "exact changes:"
    return "\n".join([head, hosts, heading, *apply] if apply else [head, hosts])


def _windows_lines(plan: dict[str, Any]) -> list[str]:
    restart = (
        "may restart the host" if (plan.get("policy") or {}).get("reboot") else "never restarts (restart it yourself)"
    )
    return [f"  {h['name']}: KB{h['kb']} to build {h.get('target_build')} (now {h.get('ubr_before', '?')}), "
            f"{h.get('file', 'no file yet')} sha256 {str(h.get('sha256', ''))[:16]}, {len(h.get('findings', []))} findings; "
            f"{restart}" for h in plan.get("hosts", []) if h.get("kb")]  # fmt: skip


def _show_summary(data: dict[str, Any]) -> str:
    ready = ", ".join(data["ready_hosts"]) or "none"
    if data["plan"].get("kind") == "windows":
        lines = _windows_lines(data["plan"])
        return "\n".join([f"{data['plan_id']}: {data['state']}; ready hosts {ready}; sha256 {data['sha256']}", *lines])
    return f"{data['plan_id']}: {data['state']}; ready hosts {ready}; {data['packages']} package versions; sha256 {data['sha256']}"


def _decision(data: dict[str, Any]) -> str:
    record = data.get("approval") or data.get("rejection") or {}
    until = f" until {record['expires_at']}" if record.get("expires_at") else ""
    who = record.get("approver") or record.get("by")
    if record.get("signer"):  # the key holder decided; the approver field is whoever asked (an MCP client)
        who = record["signer"] if record["signer"] == who else f"{record['signer']} (requested by {who})"
    return f"{data['plan_id']}: {data['state']} by {who}{until} (sha256 {data['sha256']})"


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
    return "\n".join([*lines, f"next: crowdsentinel posture remediate verify {data['plan_id']}"])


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
    return printable(f"signed {data['request_id']} ({data['action']} {data['subject']}) as {data['signer']}: "
                     "the client can now approve it")  # fmt: skip


def _guidance_table(data: dict[str, Any]) -> str:
    if not data["items"]:
        return "No open Active Directory findings."
    table, _ = _helpers()
    rows = [(i["severity"].upper(), i["domain"], i.get("source", "posture"), i["rule"].removeprefix("ad."), i["object"],
             i["example_command"] or "-") for i in data["items"]]  # fmt: skip
    return (
        table(("SEVERITY", "DOMAIN", "FROM", "RULE", "OBJECT", "EXAMPLE COMMAND (review, run yourself)"), rows)
        + f"\n{data['note']}"
    )


def _guidance_summary(data: dict[str, Any]) -> str:
    lines = [f"{data['returned']} Active Directory fixes to review ({data['note']})"]
    for i in data["items"]:
        lines.append(
            f"  [{i['severity']}] {i['domain']} {i['object']} ({i.get('source', 'posture')} {i['rule']}): {i['change']}"
        )
        if i.get("tool_says"):
            lines.append(f"      the report says (untrusted text): {i['tool_says']}")
        if i.get("reference"):
            lines.append(f"      more: {i['reference']}")
    return "\n".join(lines)


def _fix_guidance_table(data: dict[str, Any]) -> str:
    if not data["items"]:
        return "No active findings match."
    table, _ = _helpers()
    rows = [(i["severity"].upper(), printable(str(i["host"])), printable(str(i["issue"]))[:48],
             printable(str(i.get("target") or ""))[:60], printable(i["change"])[:90],
             f"--layer {i['plan']['layer']}" if i.get("plan") else "by hand") for i in data["items"]]  # fmt: skip
    footer = f"\n{data['returned']} of {data['total']} (offset {data['offset']}); commands: -o summary or -o json"
    return table(("SEVERITY", "HOST", "ISSUE", "TARGET", "CHANGE", "POSTURE PLAN"), rows) + footer


def _fix_guidance_summary(data: dict[str, Any]) -> str:
    lines = [f"{data['returned']} of {data['total']} findings, most severe first. {data['note']}"]
    for i in data["items"]:
        lines.append(f"[{i['severity']}] {printable(str(i['host']))} {printable(str(i['issue']))} "
                     f"{printable(str(i.get('target') or ''))} ({i['fingerprint'][:16]})")  # fmt: skip
        lines.append(f"  change: {printable(i['change'])}")
        lines += [f"  $ {printable(c)}" for c in i["commands"]]
        lines.append(f"  posture does it: {printable(i['plan']['cli'])}" if i.get("plan")
                     else f"  by hand: {printable(i.get('why_by_hand') or '')}")  # fmt: skip
        advice = (i.get("untrusted") or {}).get("advice")
        if advice:
            lines.append(f"  the tool advises (untrusted text): {printable(advice)}")
        if i.get("reference"):
            lines.append(f"  more: {printable(i['reference'])}")
    return "\n".join(lines)


def _status(data: dict[str, Any]) -> str:
    lines = [f"{data['plan_id']}: {data['state']} (sha256 {data['sha256'][:12]}), ready hosts "
             f"{', '.join(data['ready_hosts']) or '-'}"]  # fmt: skip
    apply = data.get("apply") or {}
    lines.extend(f"  {host.get('host')}: {host.get('status')}"
                 for host in (apply.get("hosts", []) if isinstance(apply, dict) else []))  # fmt: skip
    if isinstance(apply, dict) and apply.get("halted"):
        lines.append("  the apply halted")
    return "\n".join(lines)


def _approval_request(data: dict[str, Any]) -> str:
    return "\n".join([
        f"approval request {data['request_id']}: {data['action']} {data['subject']} (valid until {data['valid_until']})",
        "the approver signs it on the controller:", f"  {data['sign_on_controller']}",
        "or anywhere:", f"  {data['sign_anywhere']}",
        f"then: crowdsentinel posture approvals confirm {data['request_id']}",
    ])  # fmt: skip


def _grant(data: dict[str, Any]) -> str:
    return (f"hold grant {data['grant_id']}: {', '.join(data['investigations'])} for {data['selector']}, approved by "
            f"{data['approved_by']}, valid until {data['valid_until']} (pass --hold-grant {data['grant_id']})")  # fmt: skip


def _cancelled(data: dict[str, Any]) -> str:
    return printable(
        f"cancelled {data['request_id']} ({data['action']} {data['subject']}): no longer signable or usable"
    )


def _kv(data: dict[str, Any]) -> str:
    return "\n".join(f"{k}: {v}" for k, v in data.items())


RENDERERS: dict[str, dict[str, Callable[[dict[str, Any]], str]]] = {
    "remediate_apply": {"table": _apply_table, "summary": _apply_summary},
    "remediate_verify": {"table": _verify_table, "summary": _verify_summary},
    "remediate_plan": {"table": _plan_table, "summary": _plan_summary},
    "remediate_list": {"table": _list_table, "summary": _list_summary},
    "remediate_show": {"table": _show_table, "summary": _show_summary},
    "remediate_decision": {"table": _decision, "summary": _decision},
    "remediate_ticket": {
        "table": _kv,
        "summary": lambda d: (
            f"Plan {d['ticket']['plan_id']}: change ticket {d['ticket']['ticket']} ({d['ticket']['status']}); approve or reject it in the ITSM, then `posture remediate ticket-sync`"
        ),
    },
    "remediate_ticket_sync": {
        "table": _kv,
        "summary": lambda d: (
            "\n".join(
                f"- {p.get('plan_id')}: " + (p.get("error") or f"ticket {p.get('ticket')} -> {p.get('state')}")
                for p in d["plans"]
            )
            or "No plans with change tickets."
        ),
    },
    "approvals": {"table": _requests_table, "summary": _requests_summary},
    "approval_signed": {"table": _signed, "summary": _signed},
    "approval_cancelled": {"table": _cancelled, "summary": _cancelled},
    "approval_request": {"table": _approval_request, "summary": _approval_request},
    "remediate_status": {"table": _status, "summary": _status},
    "remediate_guidance": {"table": _guidance_table, "summary": _guidance_summary},
    "remediate_fix_guidance": {"table": _fix_guidance_table, "summary": _fix_guidance_summary},
    "approval_grant": {"table": _grant, "summary": _grant},
}
