"""Table and summary renderings of posture's BloodHound results (src/posture/bloodhound.py)."""

from __future__ import annotations

from typing import Any


def _check_table(data: dict[str, Any]) -> str:
    from src.posture.output import _key_values, _table

    head = _key_values((("url", data["url"]), ("version", data["version"] or "-"),
                        ("ready", "yes" if data["ready"] else "no")))  # fmt: skip
    rows = [(t["use"], t["expected_role"], t["status"], t["principal"] or "-", ", ".join(t["roles"]) or "-",
             t["detail"] or "-") for t in data["tokens"]]  # fmt: skip
    return head + "\n\n" + _table(("TOKEN", "EXPECTED", "STATUS", "USER", "ROLES", "DETAIL"), rows)


def _check_summary(data: dict[str, Any]) -> str:
    state = "ready" if data["ready"] else "not ready"
    lines = [f"BloodHound {data['version'] or '(version unknown)'} at {data['url']}: {state}"]
    lines += [f"  {t['use']} token: {t['status']}" + (f" ({t['principal']})" if t["principal"] else "")
              + (f": {t['detail']}" if t["detail"] else "") for t in data["tokens"]]  # fmt: skip
    return "\n".join(lines)


def _assess_table(data: dict[str, Any]) -> str:
    from src.posture.output import _table

    rows = [(r["rule"], r["found"], "yes" if r["complete"] else "no") for r in data["rules"]]
    counts = data["ingested"].get("counts") or {}
    tail = f"\n\ningested: {data['ingested'].get('status')} ({', '.join(f'{k} {v}' for k, v in counts.items())})"
    return (
        f"domain {data['domain']}, collected {data['collected']}\n\n"
        + _table(("RULE", "FOUND", "COMPLETE"), rows)
        + tail
    )


def _assess_summary(data: dict[str, Any]) -> str:
    found = sum(r["found"] for r in data["rules"])
    state = "complete" if data["complete"] else "partial: nothing retired"
    counts = data["ingested"].get("counts") or {}
    lines = [
        f"BloodHound assessment of {data['domain']} (collected {data['collected']}): {found} findings from "
        f"{len(data['rules'])} queries ({state})"
    ]
    lines += [f"  {r['rule']}: {r['found']}" + ("" if r["complete"] else " (incomplete)") for r in data["rules"]]
    lines.append(f"  ingested: {data['ingested'].get('status')}; " + ", ".join(f"{v} {k}" for k, v in counts.items()))
    return "\n".join(lines)


def _query_table(data: dict[str, Any]) -> str:
    from src.posture.output import _table

    rows = [(n["kind"] or "-", n["label"] or "-", "yes" if n["tier_zero"] else "no", n["objectid"] or "-")
            for n in data["nodes"]]  # fmt: skip
    edges = [(e["source"], e["kind"] or "-", e["target"]) for e in data["edges"]]
    text = _table(("KIND", "NAME", "TIER ZERO", "OBJECT ID"), rows) if rows else "No objects."
    if edges:
        text += "\n\n" + _table(("FROM", "EDGE", "TO"), edges)
    return text + ("\n(truncated)" if data["truncated"] else "")


def _query_summary(data: dict[str, Any]) -> str:
    tier_zero = sum(1 for n in data["nodes"] if n["tier_zero"])
    lines = [f"BloodHound: {len(data['nodes'])} objects ({tier_zero} Tier Zero), {len(data['edges'])} edges"
             + (" (truncated)" if data["truncated"] else "")]  # fmt: skip
    lines += [f"  {n['kind']}: {n['label']}" + (" [Tier Zero]" if n["tier_zero"] else "") for n in data["nodes"][:20]]
    return "\n".join(lines)


RENDERERS = {
    "bloodhound_query": {"table": _query_table, "summary": _query_summary},
    "bloodhound_check": {"table": _check_table, "summary": _check_summary},
    "bloodhound_assess": {"table": _assess_table, "summary": _assess_summary},
}
