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


def _resolve_summary(data: dict[str, Any]) -> str:
    head = (
        f"{data['selector']}: {data['matched']} matched, {len(data['in_scope'])} in scope, "
        f"{len(data['refused'])} refused (scope {data['scope_status']})"
    )
    refused = [f"  refused {h['name']}: {', '.join(h['reasons'])}" for h in data["refused"]]
    return "\n".join([head, *refused])


def _access_table(data: dict[str, Any]) -> str:
    rows = [(r["status"].upper().replace("_", " "), r["host"], r["detail"] or "") for r in data["results"]]
    rows += [("REFUSED", h["name"], ", ".join(h["reasons"])) for h in data["refused"]]
    table = _table(("RESULT", "HOST", "DETAIL"), rows) if rows else f"{data['selector']}: no hosts matched"
    return "\n".join([table, *(f"WARNING: {w}" for w in data.get("warnings", []))])


def _access_summary(data: dict[str, Any]) -> str:
    ok = sum(1 for r in data["results"] if r["status"] == "ok")
    problems = [r for r in data["results"] if r["status"] != "ok"]
    head = (
        f"{data['selector']}: {ok} ok, {len(problems)} not ok, {len(data['refused'])} refused by scope "
        f"({len(data['runs'])} run(s), scope {data['scope_status']})"
    )
    lines = [f"  {r['status']} {r['host']}: {r['detail']}" for r in problems]
    lines += [f"  refused {h['name']}: {', '.join(h['reasons'])}" for h in data["refused"]]
    lines += [f"  WARNING: {w}" for w in data.get("warnings", [])]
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


_RENDERERS: dict[str, dict[str, Renderer]] = {
    "doctor": {"table": _doctor_table, "summary": _doctor_summary},
    "scope": {"table": _scope_table, "summary": _scope_summary},
    "scope_import": {"table": _import_table, "summary": _import_summary},
    "resolve": {"table": _resolve_table, "summary": _resolve_summary},
    "check_access": {"table": _access_table, "summary": _access_summary},
    "tools": {"table": _tools_table, "summary": _tools_summary},
    "tools_install": {"table": _install_table, "summary": _install_summary},
}


def render(kind: str, data: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(data, indent=2, default=str)
    return _RENDERERS[kind][fmt](data)
