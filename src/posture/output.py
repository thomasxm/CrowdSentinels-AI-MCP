"""CLI renderers for posture results: json, table and summary (same formats as the IR CLI)."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Any

Renderer = Callable[[dict[str, Any]], str]
_MARK = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}


def _table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:  # cells are str()-ed
    widths = [max(len(str(cell)) for cell in column) for column in zip(headers, *rows)]
    line = "  ".join(f"{{:<{width}}}" for width in widths)
    divider = "  ".join("-" * width for width in widths)
    return "\n".join([line.format(*headers), divider, *(line.format(*map(str, row)) for row in rows)])


def _key_values(pairs: Sequence[tuple[str, Any]]) -> str:
    return _table(("FIELD", "VALUE"), [(key, ", ".join(map(str, v)) if isinstance(v, list) else v) for key, v in pairs])


def _doctor_table(data: dict[str, Any]) -> str:
    rows = [(_MARK.get(c["status"], c["status"]), c["name"], c["detail"]) for c in data["checks"]]
    return _table(("STATUS", "CHECK", "DETAIL"), rows)


def _doctor_summary(data: dict[str, Any]) -> str:
    s = data["summary"]
    head = f"Posture doctor: {'READY' if data['ready'] else 'NOT READY'} ({s['fail']} fail, {s['warn']} warn, {s['ok']} ok)"
    problems = [f"  [{c['status']}] {c['name']}: {c['detail']}" for c in data["checks"] if c["status"] != "ok"]
    return "\n".join([head, *problems])


def _scope_table(data: dict[str, Any]) -> str:
    if data["status"] == "missing":
        return _key_values([("status", "missing"), ("path", data["path"]), ("detail", data["detail"])])
    include, exclude = data["include"], data["exclude"]
    return _key_values(
        [
            ("status", data["status"]),
            ("authorised_by", data["authorised_by"]),
            ("valid_from", data["valid_from"]),
            ("valid_until", data["valid_until"]),
            ("include.cidrs", include["cidrs"]),
            ("include.fqdn_suffixes", include["fqdn_suffixes"]),
            ("include.ad_ous", include["ad_ous"]),
            ("exclude.cidrs", exclude["cidrs"]),
            ("exclude.hosts", exclude["hosts"]),
            ("exclude.asset_classes", exclude["asset_classes"]),
            ("network_scanning_allowed", data["network_scanning_allowed"]),
            ("sha256", data["sha256"]),
        ]
    )


def _scope_summary(data: dict[str, Any]) -> str:
    if data["status"] == "missing":
        return f"Scope: missing ({data['path']}). Every target is refused."
    include, exclude = data["include"], data["exclude"]
    return (
        f"Scope {data['status']} until {data['valid_until']}, authorised by {data['authorised_by']}.\n"
        f"  includes {len(include['cidrs'])} CIDR(s), {len(include['fqdn_suffixes'])} DNS suffix(es), "
        f"{len(include['ad_ous'])} AD OU(s)\n"
        f"  excludes {len(exclude['cidrs'])} CIDR(s), {len(exclude['hosts'])} host(s), "
        f"classes {', '.join(exclude['asset_classes'])}\n"
        f"  network scanning: {'allowed' if data['network_scanning_allowed'] else 'not allowed'}"
    )


def _import_table(data: dict[str, Any]) -> str:
    return _key_values([(key, data[key]) for key in ("status", "scope_status", "path", "sha256") if key in data])


def _import_summary(data: dict[str, Any]) -> str:
    return f"Scope {data['status']} ({data['scope_status']}): {data['path']} sha256 {data['sha256'][:16]}..."


def _resolve_table(data: dict[str, Any]) -> str:
    rows = [
        ("IN SCOPE", h["name"], ", ".join(h["addresses"]), h["asset_class"], ", ".join(h["matched_rules"]))
        for h in data["in_scope"]
    ]
    rows += [
        ("REFUSED", h["name"], ", ".join(h["addresses"]), h["asset_class"], ", ".join(h["reasons"]))
        for h in data["refused"]
    ]
    return (
        _table(("RESULT", "HOST", "ADDRESSES", "CLASS", "WHY"), rows)
        if rows
        else f"{data['selector']}: no hosts matched"
    )


def _holds_note(data: dict[str, Any]) -> str:
    holds = data.get("ir_holds") or {}
    if not holds.get("path"):
        return "IR holds not configured"
    return f"{holds['active']} active IR hold(s)"


def _resolve_summary(data: dict[str, Any]) -> str:
    head = (
        f"{data['selector']}: {data['matched']} matched, {len(data['in_scope'])} in scope, "
        f"{len(data['refused'])} refused (scope {data['scope_status']}; {_holds_note(data)})"
    )
    refused = [f"  refused {h['name']}: {', '.join(h['reasons'])}" for h in data["refused"]]
    return "\n".join([head, *refused])


def _acknowledged_lines(data: dict[str, Any], indent: str = "") -> list[str]:
    return [
        f"{indent}IR hold acknowledged on {host}: {', '.join(ids)}"
        for host, ids in sorted(data.get("acknowledged_holds", {}).items())
    ]


def _access_table(data: dict[str, Any]) -> str:
    rows = [(r["status"].upper().replace("_", " "), r["host"], r["detail"] or "") for r in data["results"]]
    rows += [("REFUSED", h["name"], ", ".join(h["reasons"])) for h in data["refused"]]
    table = _table(("RESULT", "HOST", "DETAIL"), rows) if rows else f"{data['selector']}: no hosts matched"
    return "\n".join([table, *_acknowledged_lines(data), *(f"WARNING: {w}" for w in data.get("warnings", []))])


def _access_summary(data: dict[str, Any]) -> str:
    ok = sum(1 for r in data["results"] if r["status"] == "ok")
    problems = [r for r in data["results"] if r["status"] != "ok"]
    head = (
        f"{data['selector']}: {ok} ok, {len(problems)} not ok, {len(data['refused'])} refused (scope or IR hold) "
        f"({len(data['runs'])} run(s), scope {data['scope_status']})"
    )
    lines = [f"  {r['status']} {r['host']}: {r['detail']}" for r in problems]
    lines += [f"  refused {h['name']}: {', '.join(h['reasons'])}" for h in data["refused"]]
    lines += _acknowledged_lines(data, "  ")
    lines += [f"  WARNING: {w}" for w in data.get("warnings", [])]
    return "\n".join([head, *lines])


def _held_host(host: dict[str, Any]) -> str:
    return host.get("fqdn") or host.get("name") or host.get("id") or ", ".join(host.get("addresses", []))


def _holds_table(data: dict[str, Any]) -> str:
    if not data["configured"]:
        return "IR holds: not configured (posture.yaml ir_bridge.holds_file)"
    rows = [
        (
            "ACTIVE" if h["active"] else "RELEASED",
            h["investigation_id"],
            _held_host(h["host"]),
            h["held_at"],
            h["held_by"],
            h["reason"][:60],
        )
        for h in data["holds"]
    ]
    if not rows:
        return f"IR holds: none recorded ({data['path']})"
    return _table(("STATE", "INVESTIGATION", "HOST", "HELD AT", "BY", "REASON"), rows)


def _holds_summary(data: dict[str, Any]) -> str:
    if not data["configured"]:
        return "IR holds: not configured (posture.yaml ir_bridge.holds_file); held hosts are not protected"
    head = f"IR holds ({data['path']}): {data['active']} active, {len(data['holds']) - data['active']} released"
    lines = [f"  {h['investigation_id']} holds {_held_host(h['host'])}" for h in data["holds"] if h["active"]]
    return "\n".join([head, *lines])


def _tools_table(data: dict[str, Any]) -> str:
    rows = [
        (t["tool"], t["version"], t["state"].upper().replace("_", " "), t["path"] or t["detail"] or "")
        for t in data["tools"]
    ]
    return _table(("TOOL", "VERSION", "STATE", "PATH / DETAIL"), rows)


def _tools_summary(data: dict[str, Any]) -> str:
    counts: dict[str, int] = {}
    for tool in data["tools"]:
        counts[tool["state"]] = counts.get(tool["state"], 0) + 1
    head = f"Tool store ({data['platform']}): " + ", ".join(f"{n} {state}" for state, n in sorted(counts.items()))
    lines = [
        f"  {t['state']} {t['tool']} {t['version']}" + (f": {t['detail']}" if t["detail"] else "")
        for t in data["tools"]
        if t["state"] != "installed"
    ]
    return "\n".join([head, *lines])


def _install_table(data: dict[str, Any]) -> str:
    rows = [
        (r["tool"], r["version"] or "", r["result"].upper().replace("_", " "), r["path"] or r["detail"] or "")
        for r in data["results"]
    ]
    return _table(("TOOL", "VERSION", "RESULT", "PATH / DETAIL"), rows)


def _install_summary(data: dict[str, Any]) -> str:
    failed = [r for r in data["results"] if r["result"] == "failed"]
    head = f"Tools ({data['platform']}): {len(data['results']) - len(failed)} ready, {len(failed)} failed"
    return "\n".join([head, *(f"  failed {r['tool']}: {r['detail']}" for r in failed)])


def _counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{n} {key}" for key, n in counts.items()) or "none"


def _findings_import_table(data: dict[str, Any]) -> str:
    rows = [
        ("status", data["status"]),
        ("run_id", data["run_id"]),
        ("scanner", data["scanner"]),
        ("observed_at", data["observed_at"]),
        ("coverage", f"{data['coverage']} host/layer(s), {data['complete_coverage']} complete"),
        *data["counts"].items(),
        ("batch_sha256", data["batch_sha256"]),
    ]
    table = _key_values([*rows, ("elasticsearch", _store_line(data["store"]))])
    return "\n".join([table, f"WARNING: {data['warning']}"]) if data["warning"] else table


def _store_line(store: dict[str, Any]) -> str:
    """One line for a findings sync result."""
    status = store["status"]
    if status == "disabled":
        return "disabled (findings stay in the local store)"
    parts = [status]
    if "sent" in store:
        parts.append(
            f"{store['sent']} sent, {store['unchanged']} unchanged, {store['failed']} failed -> {store['stream']}"
        )
    if store.get("errors"):
        parts.append("; ".join(store["errors"]))
    if store.get("hint"):
        parts.append(f"({store['hint']})")
    return ": ".join(parts[:2]) + ("; " + "; ".join(parts[2:]) if parts[2:] else "")


def _findings_import_summary(data: dict[str, Any]) -> str:
    head = f"Findings batch {data['run_id']} ({data['scanner']}): {data['status']}; {_counts(data['counts'])}"
    lines = [head, f"  Elasticsearch: {_store_line(data['store'])}"]
    return "\n".join([*lines, f"  WARNING: {data['warning']}"]) if data["warning"] else "\n".join(lines)


def _findings_sync_table(data: dict[str, Any]) -> str:
    keys = ("status", "stream", "cluster", "sent", "unchanged", "failed")
    rows = [(key, str(data[key])) for key in keys if key in data]
    rows += [("error", error) for error in data.get("errors", [])]
    return _key_values(rows + ([("hint", data["hint"])] if data.get("hint") else []))


def _scan_counts(row: dict[str, Any]) -> str:
    return ", ".join(f"{tool} {n}" for tool, n in (row.get("findings") or {}).items()) or "-"


def _standing_line(data: dict[str, Any]) -> str:
    standing = data.get("standing") or {}
    if not standing:
        return "now: nothing ingested"
    states = ", ".join(f"{n} {state}" for state, n in sorted(standing["by_state"].items())) or "none"
    severities = ", ".join(f"{n} {sev}" for sev, n in sorted(standing["by_severity"].items()))
    return (
        f"now: {standing['active']} active findings on {standing['hosts']} host(s) ({states}; {severities or '-'}), "
        f"{standing['conflicts']} where the scanners disagree"
    )


def _scan_table(data: dict[str, Any]) -> str:
    rows = [
        (r["status"].upper(), r["host"], r.get("layer", "-"), _scan_counts(r), r.get("detail") or "")
        for r in data["results"]
    ]
    rows += [("REFUSED", r.get("name", "?"), "-", "-", ", ".join(r["reasons"])) for r in data.get("refused", [])]
    table = _table(("RESULT", "HOST", "LAYER", "FINDINGS", "DETAIL"), rows)
    ingested = "; ".join(f"{t}: {i['status']} ({_counts(i['counts'])})" for t, i in data["ingested"].items())
    lines = [table, f"ingested: {ingested or 'nothing'}"]
    lines += [_standing_line(data)] if data.get("standing") else []  # the OS package layer's settled state
    lines += [_lifecycle_line(data["lifecycle"])] if data.get("lifecycle") else []
    lines += [f"WARNING: {w}" for w in data.get("warnings") or []]
    return "\n".join([*lines, f"elasticsearch: {_store_line(data['store'])}"])


def _lifecycle_line(lifecycle: dict[str, Any]) -> str:
    hosts = ", ".join(f"{host} {status}" for host, status in sorted(lifecycle.get("hosts", {}).items()))
    line = f"lifecycle: {lifecycle.get('status')}" + (f" ({hosts})" if hosts else "")
    line += f" [{lifecycle['run_id']}]" if lifecycle.get("run_id") else ""
    line += f"; ERROR: {lifecycle['error']}" if lifecycle.get("error") else ""
    return line + (f"; WARNING: {lifecycle['stale']}" if lifecycle.get("stale") else "")


def _scan_summary(data: dict[str, Any]) -> str:
    partial = sum(1 for r in data["results"] if r["status"] == "partial")
    scanned = sum(1 for r in data["results"] if r["status"] == "scanned") + partial
    head = (
        f"{data['selector']}: {scanned} scanned{f' ({partial} partial)' if partial else ''}, "
        f"{len(data['results']) - scanned} not, "
        f"{len(data.get('refused', []))} refused (scope or IR hold); layers {', '.join(data.get('layers', ['os_packages']))}"
    )
    lines = [head]
    for tool, row in data["ingested"].items():
        lines.append(f"  {tool}: {row['status']}; {_counts(row['counts'])}")
    lines += [f"  {_standing_line(data)}"] if data.get("standing") else []
    lines += [f"  {_lifecycle_line(data['lifecycle'])}"] if data.get("lifecycle") else []
    lines += [f"  [{r['status']}] {r['host']}: {r.get('detail')}" for r in data["results"] if r["status"] != "scanned"]
    lines += [f"  WARNING: {w}" for w in data.get("warnings") or []]
    return "\n".join(lines)


def _sbom_list_table(data: dict[str, Any]) -> str:
    rows = [
        (
            "OK" if i["rematchable"] else "STALE",
            i["host_name"],
            i["os"],
            i["packages"],
            i["collected_at"][:19],
            i["age_days"],
            ",".join(sorted(i["files"])),
            "yes" if i["complete"] else "no (partial)",
        )
        for i in data["inventories"]
    ]
    table = _table(("STATE", "HOST", "OS", "PACKAGES", "COLLECTED", "AGE_D", "SBOMS", "COMPLETE"), rows)
    return "\n".join([table, *(f"problem: {p}" for p in data["problems"])])


def _sbom_list_summary(data: dict[str, Any]) -> str:
    stale = sum(1 for i in data["inventories"] if not i["rematchable"])
    line = (
        f"{len(data['inventories'])} stored inventories, {stale} older than {data['max_age_days']} days "
        "(re-matching skips those: scan them)"
    )
    return "\n".join([line, *(f"  problem: {p}" for p in data["problems"])])


def _rematch_table(data: dict[str, Any]) -> str:
    rows = [(r["status"].upper(), r["host"], _scan_counts(r), r.get("detail") or "") for r in data["results"]]
    table = _table(("RESULT", "HOST", "FINDINGS", "DETAIL"), rows)
    ingested = "; ".join(f"{t}: {i['status']} ({_counts(i['counts'])})" for t, i in data["ingested"].items())
    lines = [table, f"ingested: {ingested or 'nothing'}", _standing_line(data)]
    lines += [_lifecycle_line(data["lifecycle"])] if data.get("lifecycle") else []
    lines += [f"elasticsearch: {_store_line(data['store'])}", *(f"problem: {p}" for p in data["problems"])]
    return "\n".join(lines)


def _rematch_summary(data: dict[str, Any]) -> str:
    done = sum(1 for r in data["results"] if r["status"] == "rematched")
    lines = [
        f"rematch {data['run_id']}: {done} of {len(data['results'])} inventories re-matched ({', '.join(data['scanners'])})"
    ]
    lines += [f"  {tool}: {row['status']}; {_counts(row['counts'])}" for tool, row in data["ingested"].items()]
    lines.append(f"  {_standing_line(data)}")
    lines += [f"  {_lifecycle_line(data['lifecycle'])}"] if data.get("lifecycle") else []
    lines += [
        f"  [{r['status']}] {r['host']}: {r.get('detail')}" for r in data["results"] if r["status"] != "rematched"
    ]
    return "\n".join(lines + [f"  problem: {p}" for p in data["problems"]])


def _jobs_table(data: dict[str, Any]) -> str:
    rows = [
        (j["job_id"], j["status"], j.get("selector") or "-", j["actor"], j.get("finished_at") or "")
        for j in data["jobs"]
    ]
    return _table(("JOB", "STATUS", "SELECTOR", "ACTOR", "FINISHED"), rows) if rows else "No jobs."


def _jobs_summary(data: dict[str, Any]) -> str:
    counts: dict[str, int] = {}
    for job in data["jobs"]:
        counts[job["status"]] = counts.get(job["status"], 0) + 1
    return f"{len(data['jobs'])} recent job(s): {_counts(counts) or 'none'}"


def _job_lines(data: dict[str, Any]) -> list[tuple[str, object]]:
    rows: list[tuple[str, object]] = [
        ("job", data["job_id"]),
        ("kind", data.get("kind") or "scan"),
        ("status", data["status"]),
        ("selector", data.get("selector") or "-"),
        ("hosts", ", ".join(data.get("hosts") or [])),
        ("actor", data["actor"]),
        ("queued_at", data.get("queued_at") or ""),
        ("finished_at", data.get("finished_at") or ""),
    ]
    if data.get("error"):
        rows.append(("error", data["error"]))
    result = data.get("result") or {}
    for row in result.get("results", []) if isinstance(result, dict) else []:
        if isinstance(row, dict) and "host" in row and "status" in row:  # a scan's row
            rows.append(
                (f"host {row['host']}", f"{row['status']} {_scan_counts(row)} {row.get('detail') or ''}".strip())
            )
        elif isinstance(row, dict) and "tool" in row:  # a tool install's row
            rows.append((f"tool {row['tool']}", f"{row.get('version', '')} {row.get('result', '')}".strip()))
    if data.get("kind") == "bundle_build" and isinstance(result, dict) and "bundle" in result:
        rows += [("bundle", result["bundle"]), ("files", result["files"]), ("signed", result["signed"])]
    return rows


def _job_table(data: dict[str, Any]) -> str:
    return _key_values(_job_lines(data))


def _job_summary(data: dict[str, Any]) -> str:
    result = data.get("result") or {}
    rows = [r for r in result.get("results", []) if isinstance(r, dict)] if isinstance(result, dict) else []
    scanned = sum(1 for r in rows if r.get("status") == "scanned")  # a scan's rows; other jobs' rows differ
    tail = f"; {scanned} of {len(data['hosts'])} host(s) scanned" if result and data.get("hosts") else ""
    if data.get("kind") == "bundle_build" and "bundle" in result:
        tail = f"; {_bundle_summary('build', result)}"
    return f"job {data['job_id']}: {data['status']}{tail}" + (f" ({data['error']})" if data.get("error") else "")


def _jobs_run_summary(data: dict[str, Any]) -> str:
    return data.get("detail") or f"ran {len(data['ran'])} job(s)"


def _leads_summary(data: dict[str, Any]) -> str:
    checks = ", ".join(f"{n} {check}" for check, n in sorted(data["by_check"].items())) or "none"
    return f"{data['leads']} lead(s) on {len(data['hosts'])} host(s) ({checks}) -> {data['file']}"


def _data_table(data: dict[str, Any]) -> str:
    rows = [
        (
            "FRESH" if d["fresh"] else "STALE",
            d["db"],
            d["built"] or "-",
            d["age_hours"] if d["age_hours"] is not None else "-",
            d["max_age_hours"],
            d["detail"],
        )
        for d in data["databases"]
    ]
    return _table(("STATE", "DATABASE", "BUILT", "AGE_H", "MAX_H", "DETAIL"), rows)


def _data_summary(data: dict[str, Any]) -> str:
    refresh = "`crowdsentinel posture data refresh`, or a newer offline bundle"
    if data["fresh"]:
        state = "fresh"
    elif data.get("scan_ready"):  # only feeds are stale or missing: scans run, findings are less enriched
        state = f"databases fresh, some feeds stale or missing: scans run; {refresh} enriches findings again"
    else:
        state = f"STALE: scans refuse until {refresh}"
    parts = [
        f"{d['db']} {d['age_hours']}h old" if d["age_hours"] is not None else f"{d['db']} missing"
        for d in data["databases"]
    ]
    return f"Vulnerability data {state} ({', '.join(parts)})"


def _token_table(data: dict[str, Any]) -> str:
    rows = [(k, data[k]) for k in ("subject", "scopes", "expires_at", "jti")] + [("token", data["token"])]
    return _key_values(rows)


def _token_summary(data: dict[str, Any]) -> str:
    head = f"Token for {data['subject']} ({' '.join(data['scopes'])}), expires {data['expires_at']}, jti {data['jti']}"
    return f"{head}\n{data['token']}"


def _token_revoke_summary(data: dict[str, Any]) -> str:
    until = f"until it expires at {data['expires_at']}" if data["expires_at"] else "for good (expiry unknown)"
    return f"Token {data['jti']} revoked at {data['revoked_at']}, {until} ({data['revoked']} on the list)"


def _findings_sync_summary(data: dict[str, Any]) -> str:
    return f"Findings sync: {_store_line(data)}"


def _issue(finding: dict[str, Any]) -> str:
    return (finding.get("vulnerability") or finding.get("rule") or {}).get("id", "")


def _severity(finding: dict[str, Any]) -> str:
    return (finding.get("vulnerability") or finding.get("rule") or {}).get("severity", "unknown")


def _package(finding: dict[str, Any]) -> str:
    """`name version`; for checks about a file (`(not packaged)`, `(repository)`...), its path."""
    package = finding.get("package") or {}
    if str(package.get("name", "")).startswith("(") and package.get("path"):
        return str(package["path"])
    return " ".join(part for part in (package.get("name"), package.get("version")) if part)


def _findings_table(data: dict[str, Any]) -> str:
    if not data["findings"]:
        return f"No findings match ({data['total']} total)."
    rows = [
        (
            _severity(f).upper(),
            f["posture"]["state"] + (" !" if f["posture"]["conflict"] else ""),
            f["host"]["name"],
            f["posture"]["layer"],
            _issue(f),
            _package(f)[:48],
            _risk_cell(f),
            f["posture"]["fingerprint"][:12],
        )
        for f in data["findings"]
    ]
    start = data["offset"] + 1
    footer = (
        f"Showing {start}-{data['offset'] + data['returned']} of {data['total']} "
        "(! = scanners disagree; * = due date assumes the stricter value of something unknown)"
    )
    headers = ("SEVERITY", "STATE", "HOST", "LAYER", "ISSUE", "PACKAGE", "RISK", "FINGERPRINT")
    return "\n".join([_table(headers, rows), footer])


def _risk_cell(finding: dict[str, Any]) -> str:
    """Compact: `KEV act due 2026-11-17` / `attend 60d` / `-` (SSVC decision, the SLA due date)."""
    risk = finding["posture"].get("risk") or {}
    parts = ["KEV"] if (risk.get("kev") or {}).get("listed") else []
    decision = (risk.get("ssvc") or {}).get("decision")
    parts += [decision] if decision else []
    sla = risk.get("sla") or {}
    if sla.get("due"):
        parts.append(f"due {sla['due']}{'*' if sla.get('assumed') else ''}")
    elif sla.get("timeline") == "fix on system upgrade":
        parts.append("at upgrade")
    return " ".join(parts) or "-"


def _risk_lines(risk: dict[str, Any] | None) -> list[tuple[str, object]]:
    if not risk:
        return [("risk", "not a CVE: no KEV/EPSS/SSVC")]
    kev, epss, ssvc_view, sla = risk.get("kev") or {}, risk.get("epss"), risk.get("ssvc") or {}, risk.get("sla") or {}
    listed_value = kev.get("listed")
    listed = (
        f"listed {kev.get('date_added')} (catalogue due {kev.get('due_date')})"
        if listed_value is True
        else "not listed"
        if listed_value is False
        else "unknown (feed not installed)"
    )
    lines: list[tuple[str, object]] = [
        (
            "kev",
            listed + (", ransomware" if kev.get("ransomware") else ""),
        ),
        ("epss", f"{epss['score']:.4f} (percentile {epss['percentile']:.3f})" if epss else "unknown"),
        (
            "ssvc",
            f"{ssvc_view.get('decision') or 'undecided'} ({ssvc_view.get('exploitation') or '?'}/{ssvc_view.get('automatable') or '?'}/"
            f"{ssvc_view.get('technical_impact') or '?'}/{ssvc_view.get('mission_impact') or '?'} from {ssvc_view.get('mission_impact_from')})"
            + (f"; missing {', '.join(ssvc_view['missing'])}" if ssvc_view.get("missing") else ""),
        ),
    ]
    if sla and "publicly_exposed" in sla:  # BOD 26-04: the exposure decides the timeline
        exposure = (
            "exposed (assumed: not stated)"
            if sla.get("exposure_assumed")
            else ("exposed" if sla.get("publicly_exposed") else "not exposed")
        )
        assumed = f"; assumed (unknown, stricter value): {', '.join(sla['assumed'])}" if sla.get("assumed") else ""
        lines.append(
            ("due (bod-26-04)", f"{sla.get('due') or sla.get('timeline')} ({sla.get('timeline')}); {exposure}{assumed}")
        )
    elif sla:  # pci-dss-4 or custom
        lines.append((f"due ({sla['policy']})", f"{sla.get('due') or '-'} ({sla.get('timeline')})"))
    return lines


def _findings_summary(data: dict[str, Any]) -> str:
    counts = data["counts"]
    order = ["critical", "high", "medium", "low", "info", "unknown"]
    severities = {k: counts["by_severity"][k] for k in order if k in counts["by_severity"]}
    lines = [
        f"Findings ({data['tenant']}): {data['total']} match; by state: {_counts(counts['by_state'])}; "
        f"by severity: {_counts(severities)}"
    ]
    lines += [
        f"  {_severity(f)} {_issue(f)} on {f['host']['name']} ({f['posture']['layer']}, {f['posture']['state']}; {_risk_cell(f)})"
        for f in data["findings"][:10]
    ]
    return "\n".join(lines)


def _finding_table(data: dict[str, Any]) -> str:
    posture = data["posture"]
    rows = [
        ("fingerprint", posture["fingerprint"]),
        ("host", f"{data['host']['name']} ({data['host']['id']})"),
        ("layer", posture["layer"]),
        ("issue", _issue(data)),
        ("severity", _severity(data)),
        ("package", _package(data)),
        ("state", posture["state"]),
        ("first_seen", posture["first_seen"]),
        ("last_seen", posture["last_seen"]),
        ("fixed_at", posture["fixed_at"] or ""),
        ("conflict", posture["conflict"]),
        (
            "fix",
            (posture.get("fix") or {}).get("version")
            or ("available" if (posture.get("fix") or {}).get("available") else ""),
        ),
        (
            "sources",
            [f"{s['scanner']} {s['version']} ({'present' if s['present'] else 'absent'})" for s in posture["sources"]],
        ),
        ("title (untrusted)", (posture.get("untrusted") or {}).get("title", "")),
        *_risk_lines(posture.get("risk")),
        *_fix_lines(data.get("remediation")),
    ]
    return _key_values(rows)


def _finding_summary(data: dict[str, Any]) -> str:
    posture = data["posture"]
    sources = ", ".join(s["scanner"] for s in posture["sources"] if s["present"]) or "none present"
    fix = data.get("remediation") or {}
    how = (f"\n  fix: {_printable(str(fix.get('change')))}" + "".join(f"\n    $ {_printable(c)}" for c in fix.get("commands") or [])
           + (f"\n  posture does it: {_printable(fix['plan']['cli'])}" if fix.get("plan") else "")) if fix else ""  # fmt: skip
    return (
        f"{_severity(data)} {_issue(data)} on {data['host']['name']} ({posture['layer']}): {posture['state']}, "
        f"first seen {posture['first_seen']}, sources: {sources}; risk: {_risk_cell(data)}"
    ) + how


def _fix_lines(fix: dict[str, Any] | None) -> list[tuple[str, Any]]:
    """The finding's fix (src/posture/remediation/guidance.py) as table rows."""
    if not fix:
        return []
    plan = fix.get("plan")
    return [("how to fix", _printable(str(fix.get("change") or ""))),
            ("fix commands", [_printable(c) for c in fix.get("commands") or []]),
            ("posture plan", _printable(plan["cli"] if plan else f"none: {fix.get('why_by_hand') or ''}"))]  # fmt: skip


def _printable(text: str) -> str:
    """Host text for a terminal: control, format and separator characters shown as escapes."""
    from src.posture.output_remediation import printable

    return printable(text)


_SETUP_MARK = {
    "ok": "OK",
    "changed": "CHANGED",
    "pending": "PENDING",
    "skipped": "SKIP",
    "blocked": "BLOCKED",
    "manual": "MANUAL",
    "failed": "FAIL",
}
_SETUP_HEADLINE = {
    0: "converged",
    1: "FAILED",
    3: "PREFLIGHT FAILED (nothing changed)",
    4: "installed; manual actions outstanding",
    10: "changes pending (check mode: nothing changed)",
}


def _change_line(change: dict[str, Any]) -> str:
    text = f"{'[manual] ' if change['manual'] else ''}{change['action']} {change['target']}"
    return f"{text}: {change['detail']}" if change["detail"] else text


def _setup_table(data: dict[str, Any]) -> str:
    rows: list[tuple[str, str, str]] = []
    for step in data["steps"]:
        rows.append((_SETUP_MARK.get(step["status"]) or str(step["status"]), step["id"], step["detail"]))
        rows.extend(("", "", f"- {_change_line(change)}") for change in step["changes"])
    table = "\n".join(line.rstrip() for line in _table(("STATUS", "STEP", "DETAIL"), rows).splitlines())
    return table + "\n\n" + _setup_counts(data)


def _setup_counts(data: dict[str, Any]) -> str:
    counts = ", ".join(
        f"{data[key]} {key}" for key in ("changed", "pending", "manual", "failed", "blocked") if data[key]
    )
    operation = data.get("operation", "setup")
    headline = "done" if operation == "uninstall" and data["exit_code"] == 0 else _SETUP_HEADLINE.get(data["exit_code"])
    head = f"Posture {operation}{' --check' if data['check'] else ''}: {headline or 'done'}"
    tail = f" (exit {data['exit_code']}{'; ' + counts if counts else ''})"
    log = f"\nlog: {data['log']}" if data["log"] else ""
    return head + tail + log


def _setup_summary(data: dict[str, Any]) -> str:
    lines = [_setup_counts(data)]
    for step in data["steps"]:
        if step["status"] in {"ok", "skipped"} and not step["changes"]:
            continue
        lines.append(f"  [{step['status']}] {step['id']}{': ' + step['detail'] if step['detail'] else ''}")
        lines.extend(f"      - {_change_line(change)}" for change in step["changes"])
    return "\n".join(lines)


def setup_diffs(data: dict[str, Any]) -> str:
    diffs = [change["diff"] for step in data["steps"] for change in step["changes"] if change.get("diff")]
    return "\n".join(diffs) if diffs else "(no file diffs)"


def _executor_summary(data: dict[str, Any]) -> str:
    where = f"Semaphore {data['url']} project {data['project_id']}"
    if data["in_sync"]:
        state = "ready" if data["check"] else "in sync (nothing to change)"
    else:
        state = ("would change: " if data["check"] else "changed: ") + "; ".join(data["changes"])
    left = data["leftover_run_inventories"]
    return f"{where}: {state}" + (f"; run inventories left behind: {', '.join(left)}" if left else "")


def _handoff_report_summary(data: dict[str, Any]) -> str:
    lines = [f"Handoff {data['investigation_id']} ({data['label'].split(':')[0]}): {len(data['hosts'])} host(s) named"]
    for row in data["hosts"]:
        named = (
            row["as_named"].get("name") or row["as_named"].get("fqdn") or ",".join(row["as_named"].get("addresses", []))
        )
        if not row["matched"]:
            lines.append(f"- {named}: not in posture's inventory")
        for m in row["matched"]:
            cves = [c for c, found in m["hinted_cves"].items() if found]
            pkgs = {n: v for n, v in (m.get("packages") or {}).items() if v}
            lines.append(f"- {named} -> {m['host']}: {'in scope' if m['in_scope'] else 'NOT admitted ' + ','.join(m['refused'])}; "
                         f"{m['active']} active findings; hinted CVEs present: {', '.join(cves) or 'none'}; "
                         f"hinted packages installed: {', '.join(f'{n} {v[0]}' for n, v in pkgs.items()) or 'none'}; "
                         f"integrity leads: {m['integrity_leads']}")  # fmt: skip
    return "\n".join(lines)


def _scanners_table(data: dict[str, Any]) -> str:
    rows = [(r["layer"], r["scanner"], r["platforms"], r["distribution"], r["version"] or "-", r["state"] or "-")
            for r in data["scanners"]]  # fmt: skip
    return _table(("LAYER", "SCANNER", "PLATFORMS", "DISTRIBUTION", "VERSION", "STATE"), rows)


def _host_summary(data: dict[str, Any]) -> str:
    layers = "; ".join(f"{layer}: {_counts(c)}" for layer, c in sorted(data["by_layer"].items())) or "none"
    lines = [f"{data['host']}: {data['active_findings']} active findings ({layers}); {data['kev']} in CISA KEV; "
             f"{data['integrity_leads']} integrity leads"]  # fmt: skip
    lines += [f"  {a['issue']} {a['severity']}{' KEV' if a['kev'] else ''} {a['package'] or ''} {a['version'] or ''}"
              f"{' -> ' + a['fixed_in'] if a['fixed_in'] else ''} (SSVC {a['ssvc'] or '-'}, due {a['due'] or '-'})"
              for a in data["top_actions"]]  # fmt: skip
    lines += [f"  last scanned: {c['layer']} by {c['scanner']} at {c['observed_at']}" for c in data["last_scanned"]]
    return "\n".join(lines)


def _exposure_summary(data: dict[str, Any]) -> str:
    what = data["issue"] or data["package"]
    lines = [f"{what}: {data['hosts']} host(s), {data['active_findings']} active finding(s)"]
    lines += [f"  {h['host']}: " + ", ".join(sorted({f"{f['package'] or f['issue']} {f['version'] or ''}".strip() for f in h["findings"]}))
              for h in data["affected"]]  # fmt: skip
    return "\n".join(lines)


def _vuln_summary(data: dict[str, Any]) -> str:
    kev = data["kev"]
    epss = data["epss"] or {}
    return (f"{data['cve']}: KEV {'listed ' + str(kev.get('date_added')) if kev else 'not listed'}; "
            f"EPSS {epss.get('score', '-')} (percentile {epss.get('percentile', '-')}); "
            f"Vulnrichment {'present' if data['vulnrichment'] else 'none'}; "
            f"fleet: {data['fleet']['active_findings']} active finding(s) on {', '.join(data['fleet']['hosts']) or 'no host'}")  # fmt: skip


def _tenants_summary(data: dict[str, Any]) -> str:
    lines = [f"{len(data['tenants'])} home(s) under {data['base']}: " + ("ok" if data["ok"] else "PROBLEMS")]
    for r in data["tenants"]:
        state = "scope installed" if r["scope"] else "no scope"
        lines.append(f"- {r['tenant']}: {r['home']} ({state}{', findings' if r['findings_store'] else ''})"
                     + ("".join(f" - {p}" for p in r["problems"])))  # fmt: skip
    return "\n".join(lines)


def _webhooks_summary(data: dict[str, Any]) -> str:
    rows = data["webhooks"]
    if not rows:
        return "No webhooks configured (posture.yaml webhooks)."
    lines = [f"{len(rows)} webhook(s): " + ("ok" if data["ok"] else "PROBLEMS")]
    for r in rows:
        state = f"{r['delivered']} delivered, {r['pending']} waiting" if r["pending"] is not None else "stopped"
        problem = (
            f" - {r['last_error']}" + (f" (retry {r['retry_at']})" if r.get("retry_at") else "")
            if r["last_error"]
            else ""
        )
        lines.append(
            f"- {r['name']} -> {r['url']} [{', '.join(r['events'])}]{' signed' if r['signed'] else ''}: {state}{problem}"
        )
    return "\n".join(lines)


def _deliver_summary(data: dict[str, Any]) -> str:
    parts = [
        f"{r['name']}: {r['sent']} sent" + (f", error: {r['error']}" if r["error"] else "") for r in data["webhooks"]
    ]
    return f"Webhooks: {data['sent']} event(s) sent" + (" (" + "; ".join(parts) + ")" if parts else ", none configured")


def _export_summary(data: dict[str, Any]) -> str:
    more = "; more matched than one export holds: narrow the filters" if data["truncated"] else ""
    more += "; an existing file was replaced" if data.get("replaced") else ""
    return (f"Exported {data['findings']} finding(s) as {data['format']} to {data['destination']} "
            f"({data['bytes']} bytes, sha256 {data['sha256'][:16]}...; filters: {data['filters']}){more}")  # fmt: skip


def _segments_table(data: dict[str, Any]) -> str:
    rows = [(r["name"], ", ".join(r["networks"] + r["fqdn_suffixes"]), r["jump"] or "direct",
             str(r["max_parallel"] or "-"), "; ".join(r["problems"]) or "ok") for r in data["segments"]]  # fmt: skip
    return (
        _table(("segment", "members", "jump host", "max parallel", "status"), rows)
        if rows
        else "No segments configured."
    )


def _segments_summary(data: dict[str, Any]) -> str:
    rows = data["segments"]
    if not rows:
        return "No segments configured: every host is reached directly."
    behind = [r for r in rows if r["jump"]]
    lines = [
        f"{len(rows)} segment(s), {len(behind)} behind a jump host: " + ("ready" if data["ready"] else "NOT READY")
    ]
    lines += [f"- {r['name']}: {r['jump'] or 'direct'}{' - ' + '; '.join(r['problems']) if r['problems'] else ''}"
              for r in rows]  # fmt: skip
    return "\n".join(lines)


def _bundle_summary(step: str, data: dict[str, Any]) -> str:
    if step == "build":
        return (f"Bundle built: {data['bundle']} ({data['files']} files, {data['bytes'] / 1e6:.0f} MB, "
                f"{data['platform']}, Python {data['python']}), unsigned: sign it with `crowdsentinel posture bundle sign`")  # fmt: skip
    if step == "sign":
        return f"Bundle signed: {data['bundle']} ({data['signature']})"
    return (f"Bundle verified: {data['bundle']}, signed by {data['signed_by']}, {data['files']} files as listed, "
            f"posture {data['posture_version']} for {data['platform']}, Python {data['python']} (built {data['created']})")  # fmt: skip


_RENDERERS: dict[str, dict[str, Renderer]] = {
    "doctor": {"table": _doctor_table, "summary": _doctor_summary},
    "scope": {"table": _scope_table, "summary": _scope_summary},
    "scope_import": {"table": _import_table, "summary": _import_summary},
    "resolve": {"table": _resolve_table, "summary": _resolve_summary},
    "check_access": {"table": _access_table, "summary": _access_summary},
    "scan": {"table": _scan_table, "summary": _scan_summary},
    "data": {"table": _data_table, "summary": _data_summary},
    "sbom_list": {"table": _sbom_list_table, "summary": _sbom_list_summary},
    "jobs": {"table": _jobs_table, "summary": _jobs_summary},
    "leads": {"table": _leads_summary, "summary": _leads_summary},
    "job": {"table": _job_table, "summary": _job_summary},
    "jobs_run": {"table": _jobs_run_summary, "summary": _jobs_run_summary},
    "rematch": {"table": _rematch_table, "summary": _rematch_summary},
    "holds": {"table": _holds_table, "summary": _holds_summary},
    "findings_import": {"table": _findings_import_table, "summary": _findings_import_summary},
    "findings_sync": {"table": _findings_sync_table, "summary": _findings_sync_summary},
    "token": {"table": _token_table, "summary": _token_summary},
    "token_revoke": {"table": lambda d: _key_values(list(d.items())), "summary": _token_revoke_summary},
    "findings": {"table": _findings_table, "summary": _findings_summary},
    "finding": {"table": _finding_table, "summary": _finding_summary},
    "tools": {"table": _tools_table, "summary": _tools_summary},
    "tools_install": {"table": _install_table, "summary": _install_summary},
    "setup": {"table": _setup_table, "summary": _setup_summary},
    "bundle_build": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: _bundle_summary("build", d),
    },
    "bundle_sign": {"table": lambda d: _key_values(tuple(d.items())), "summary": lambda d: _bundle_summary("sign", d)},
    "executor_sync": {"table": lambda d: _key_values(tuple(d.items())), "summary": _executor_summary},
    "handoff_import": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: (
            f"Handoff {d['investigation_id']}: {d['status']}, {d['hosts']} host(s); select them with {d['selector']}"
        ),
    },
    "handoff_list": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: (
            "\n".join(
                f"- {r['investigation_id']}: {r.get('hosts', '?')} host(s) {r.get('selector', r.get('problem', ''))}"
                for r in d["handoffs"]
            )
            or "No handoffs imported."
        ),
    },
    "handoff_report": {"table": lambda d: _key_values(tuple(d.items())), "summary": _handoff_report_summary},
    "scanners": {"table": _scanners_table, "summary": _scanners_table},
    "host_summary": {"table": lambda d: _key_values(tuple(d.items())), "summary": _host_summary},
    "exposure": {"table": lambda d: _key_values(tuple(d.items())), "summary": _exposure_summary},
    "vuln": {"table": lambda d: _key_values(tuple(d.items())), "summary": _vuln_summary},
    "kibana_objects": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: (
            f"{d['objects']} Kibana saved objects for {d['index_prefix']}-*: {d['file']} ({d['import']})"
        ),
    },
    "tenants": {"table": lambda d: _key_values(tuple(d.items())), "summary": _tenants_summary},
    "webhooks": {"table": lambda d: _key_values(tuple(d.items())), "summary": _webhooks_summary},
    "webhooks_deliver": {"table": lambda d: _key_values(tuple(d.items())), "summary": _deliver_summary},
    "webhook_skip": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: f"Webhook {d['name']}: skipped one {d['skipped']} event ({d['delivery'][:16]}...)",
    },
    "webhook_reset": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: f"Webhook {d['name']}: skipped {d['skipped_entries']} ledger entries",
    },
    "export": {"table": lambda d: _key_values(tuple(d.items())), "summary": _export_summary},
    "segments_status": {"table": _segments_table, "summary": _segments_summary},
    "executor_status": {"table": lambda d: _key_values(tuple(d.items())), "summary": _executor_summary},
    "bundle_verify": {
        "table": lambda d: _key_values(tuple(d.items())),
        "summary": lambda d: _bundle_summary("verify", d),
    },
}


def render(kind: str, data: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(data, indent=2, default=str)
    if kind == "discover":
        lines = [f"swept {', '.join(data['networks'])}: {data['answered']} answered, {data['known']} in an inventory"]
        lines += [f"  inventory gap: {address}" for address in data["gaps"]]
        lines += [f"ingested: {k}: {v['status']} ({_counts(v['counts'])})" for k, v in data["ingested"].items()]
        return "\n".join(lines)
    if kind == "upstreams":
        rows = [(u["name"], u["preset"], "yes" if u["ready"] else "no", ", ".join(u["allowed"]) or "-")
                for u in data["upstreams"]]  # fmt: skip
        return _table(("UPSTREAM", "PRESET", "READY", "ALLOWED"), rows) if rows else "No upstreams configured."
    if kind == "upstream_call":
        from src.posture.output_upstreams import render_call

        return render_call(data, fmt, _table)
    if kind.startswith("bloodhound_"):
        from src.posture.output_bloodhound import RENDERERS as BLOODHOUND

        return BLOODHOUND[kind][fmt](data)
    if kind.startswith("exception"):
        from src.posture.output_exceptions import RENDERERS as EXCEPTIONS

        return EXCEPTIONS[kind][fmt](data)
    if kind.startswith(("remediate_", "approval")):
        from src.posture.output_remediation import RENDERERS

        return RENDERERS[kind][fmt](data)
    return _RENDERERS[kind][fmt](data)
