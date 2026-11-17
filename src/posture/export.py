"""`crowdsentinel posture export`: findings for other tools and people (MCP: `posture_export`).

Formats:
- `ecs`: one ECS JSON document per line, as the Elasticsearch store receives them.
- `csv`: one row per finding, for spreadsheets.
- `ocsf`: one OCSF event per line (src/posture/export_ocsf.py), for security data lakes.
- `html`: a self-contained report (src/posture/export_html.py).

Every finding carries its risk: KEV, EPSS, SSVC and the BOD 26-04 due date. The same filters as
`findings list` select the findings, at most MAX_FINDINGS of them. The export is written to a
file (0600; the default is `<home>/exports/`) or to standard output. Every export is recorded in
the ledger with its format, count and SHA-256: findings leaving posture are an event.

Host-derived text (package names, titles, paths) is untrusted. CSV cells that a spreadsheet
would run as a formula are prefixed with an apostrophe, and the HTML escapes everything.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import secrets
from dataclasses import replace
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.errors import PostureError
from src.posture.export_html import render as render_html
from src.posture.export_ocsf import event as ocsf_event
from src.posture.findings.store import Filters, FindingsStore
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.setup.files import atomic_write

FORMATS = ("ecs", "csv", "ocsf", "html")
EXTENSIONS = {"ecs": "ndjson", "csv": "csv", "ocsf": "ndjson", "html": "html"}
MAX_FINDINGS = 100_000
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
CSV_COLUMNS = ("fingerprint", "state", "severity", "layer", "host_name", "host_id", "issue", "title", "package",
               "package_version", "fixed_in", "fix_available", "kev", "epss", "ssvc", "due", "first_seen",
               "last_seen", "fixed_at", "scanners")  # fmt: skip


def _safe_cell(value: Any) -> str:
    """A CSV cell no spreadsheet runs: a leading = + - @ (or tab, CR) gets an apostrophe."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def _csv_row(document: dict[str, Any]) -> list[str]:
    posture = document["posture"]
    risk = posture.get("risk") or {}
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    package, fix = document.get("package") or {}, posture.get("fix") or {}
    values = {
        "fingerprint": posture["fingerprint"], "state": posture["state"],
        "severity": vulnerability.get("severity") or rule.get("severity") or "unknown", "layer": posture["layer"],
        "host_name": (document.get("host") or {}).get("name"), "host_id": (document.get("host") or {}).get("id"),
        "issue": vulnerability.get("id") or rule.get("id") or posture.get("check_id"),
        "title": (posture.get("untrusted") or {}).get("title") or rule.get("name"),
        "package": package.get("name"), "package_version": package.get("version"), "fixed_in": fix.get("version"),
        "fix_available": "" if not fix else ("yes" if fix.get("available") else "no"),
        "kev": "yes" if (risk.get("kev") or {}).get("listed") else "", "epss": (risk.get("epss") or {}).get("score"),
        "ssvc": (risk.get("ssvc") or {}).get("decision"), "due": (risk.get("sla") or {}).get("due"),
        "first_seen": posture["first_seen"], "last_seen": posture["last_seen"], "fixed_at": posture.get("fixed_at"),
        "scanners": " ".join(sorted({str(s.get("scanner")) for s in posture.get("sources") or []})),
    }  # fmt: skip
    return [_safe_cell(values[column]) for column in CSV_COLUMNS]


def _csv(documents: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    writer.writerows(_csv_row(d) for d in documents)
    return buffer.getvalue()


def _lines(items: Any) -> str:
    return "".join(json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n" for item in items)


def render(fmt: str, documents: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    if fmt == "ecs":
        return _lines(documents)
    if fmt == "csv":
        return _csv(documents)
    if fmt == "ocsf":
        return _lines(ocsf_event(d, meta["tenant"], meta["version"]) for d in documents)
    if fmt == "html":
        return render_html(documents, meta)
    raise PostureError(f"unknown export format {fmt!r} (one of {', '.join(FORMATS)})")


def collect(ctx: Any, filters: Filters, wanted: Any) -> tuple[list[dict[str, Any]], bool, str]:
    """(findings with their risk, whether more matched than MAX_FINDINGS, tenant)."""
    from src.posture.enrich.risk import Enricher
    from src.posture.enrich.views import keep

    config = load_posture_config(ctx.home).config
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return [], False, config.tenant
    documents, truncated = store.matching(config.tenant, replace(filters, offset=0), MAX_FINDINGS)
    now = ctx.now()
    with Enricher(ctx.home, config, now) as enricher:
        enriched = [enricher.enrich(d) for d in documents]
    return [d for d in enriched if keep(d, wanted, now)], truncated, config.tenant


def export(ctx: Any, actor: str, fmt: str, filters: Filters, wanted: Any, *, target: Path | None = None,
           to_stdout: bool = False) -> tuple[dict[str, Any], str | None]:  # fmt: skip
    """Write the export to `target` (default `<home>/exports/findings-<time>.<ext>`), or return
    its text for standard output; (summary, text or None). Ledgered either way."""
    from src.version import __version__

    if fmt not in FORMATS:
        raise PostureError(f"unknown export format {fmt!r} (one of {', '.join(FORMATS)})")
    documents, truncated, tenant = collect(ctx, filters, wanted)
    now = ctx.now()
    meta = {"tenant": tenant, "generated_at": now.isoformat(), "version": __version__, "truncated": truncated,
            "filters": _describe(filters, wanted)}  # fmt: skip
    text = render(fmt, documents, meta)
    content = text.encode("utf-8")
    digest = hashlib.sha256(content).hexdigest()
    destination = "stdout"
    if not to_stdout:
        name = f"findings-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}.{EXTENSIONS[fmt]}"
        path = target or ensure_private_dir(ctx.home.root / "exports") / name
        atomic_write(path, content)
        destination = str(path)
    summary = {"format": fmt, "findings": len(documents), "truncated": truncated, "bytes": len(content),
               "sha256": digest, "destination": destination, "tenant": tenant, "filters": meta["filters"]}  # fmt: skip
    append_entry(ctx.home.ledger_file, actor=actor, action="findings_export", subject=destination,
                 detail={k: summary[k] for k in ("format", "findings", "truncated", "sha256", "filters")})  # fmt: skip
    return summary, (text if to_stdout else None)


def _describe(filters: Filters, wanted: Any) -> str:
    parts = [f"{name}={','.join(value)}" for name, value in (("host", filters.hosts), ("layer", filters.layers),
             ("state", filters.states), ("severity", filters.severities)) if value]  # fmt: skip
    parts += [f"{name}={value}" for name, value in (("issue", filters.issue), ("scanner", filters.scanner),
              ("package", filters.package)) if value]  # fmt: skip
    if filters.conflict_only:
        parts.append("conflict")
    risk = wanted.to_dict() if wanted is not None else {}
    parts += [f"{k}={v}" for k, v in risk.items() if v not in (None, False, [], ())]
    return " ".join(parts) or "none"
