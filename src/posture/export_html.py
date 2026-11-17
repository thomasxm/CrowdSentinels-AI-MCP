"""Findings as one self-contained HTML report: counts by severity, state and layer, then a table,
most severe first. Every value is escaped: package names, titles and paths come from hosts and
scanners and are untrusted. The page loads nothing and runs no script (its CSP says so too).
"""

from __future__ import annotations

import html
from collections import Counter
from typing import Any

MAX_ROWS = 5_000  # beyond this the report says how many more the CSV or ECS export holds
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
_STYLE = """
body{font:14px/1.45 system-ui,sans-serif;margin:24px;color:#1b1f24;background:#fff}
h1{font-size:20px;margin:0 0 4px}p.meta{color:#57606a;margin:0 0 16px;overflow-wrap:anywhere}
.cards{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}.card{border:1px solid #d0d7de;border-radius:6px;padding:8px 12px}
.card b{display:block;font-size:18px}.scroll{overflow-x:auto;max-width:100%}table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #d0d7de;padding:4px 6px;text-align:left;vertical-align:top;white-space:nowrap}
td.wrap{white-space:normal;overflow-wrap:break-word;min-width:14em;max-width:36em}
td.id{white-space:normal;overflow-wrap:anywhere;min-width:9em;max-width:16em}
th{background:#f6f8fa;position:sticky;top:0}.critical{color:#a40e26;font-weight:600}.high{color:#bc4c00;font-weight:600}
.medium{color:#7d4e00}.note{color:#57606a;margin:12px 0}
@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}th{background:#161b22}
th,td,.card{border-color:#30363d}p.meta,.note{color:#8b949e}}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _issue(document: dict[str, Any]) -> tuple[str, str]:
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    severity = str(vulnerability.get("severity") or rule.get("severity") or "unknown")
    return str(vulnerability.get("id") or rule.get("id") or document["posture"].get("check_id") or ""), severity


def _row(document: dict[str, Any]) -> str:
    posture = document["posture"]
    risk = posture.get("risk") or {}
    issue, severity = _issue(document)
    package = document.get("package") or {}
    fix = (posture.get("fix") or {}).get("version") or ""
    epss = (risk.get("epss") or {}).get("score")
    due = (risk.get("sla") or {}).get("due") or ""
    title = (posture.get("untrusted") or {}).get("title") or (document.get("rule") or {}).get("name") or ""
    cells = [
        f'<td class="{_e(severity)}">{_e(severity)}</td>',
        f"<td>{_e(posture['state'])}</td>",
        f"<td>{_e((document.get('host') or {}).get('name'))}</td>",
        f"<td>{_e(posture['layer'])}</td>",
        f'<td class="id">{_e(issue)}</td>',
        f'<td class="wrap">{_e(title)}</td>',
        f'<td class="wrap">{_e(" ".join(x for x in (package.get("name"), package.get("version")) if x))}</td>',
        f'<td class="id">{_e(fix)}</td>',
        f"<td>{'yes' if (risk.get('kev') or {}).get('listed') else ''}</td>",
        f"<td>{_e(f'{epss:.3f}' if isinstance(epss, (int, float)) else '')}</td>",
        f"<td>{_e(((risk.get('ssvc') or {}).get('decision')) or '')}</td>",
        f"<td>{_e(due)}</td>",
    ]
    return "<tr>" + "".join(cells) + "</tr>"


def _cards(title: str, counts: Counter, order: tuple[str, ...] = ()) -> str:
    keys = [k for k in order if k in counts] + sorted(k for k in counts if k not in order)
    cards = "".join(f'<div class="card">{_e(k)}<b>{counts[k]}</b></div>' for k in keys)
    return f'<h2>{_e(title)}</h2><div class="cards">{cards or "<div class=card>none<b>0</b></div>"}</div>'


class Report:
    """The report built a finding at a time: counts for all, rows for the first MAX_ROWS."""

    def __init__(self, meta: dict[str, Any]) -> None:
        self.meta = meta
        self.severity: Counter = Counter()
        self.state: Counter = Counter()
        self.layer: Counter = Counter()
        self.kev = 0
        self.count = 0
        self.rows: list[str] = []

    def add(self, document: dict[str, Any]) -> None:
        self.count += 1
        self.severity[_issue(document)[1]] += 1
        self.state[document["posture"]["state"]] += 1
        self.layer[document["posture"]["layer"]] += 1
        self.kev += bool(((document["posture"].get("risk") or {}).get("kev") or {}).get("listed"))
        if len(self.rows) < MAX_ROWS:
            self.rows.append(_row(document))

    def html(self) -> str:
        meta, more = self.meta, self.count - len(self.rows)
        headers = ("Severity", "State", "Host", "Layer", "Issue", "Title", "Package", "Fixed in", "KEV", "EPSS",
                   "SSVC", "Due")  # fmt: skip
        notes = [f"{more} more findings are not shown here; the CSV or ECS export holds them all."] if more else []
        if meta.get("truncated"):
            notes.append("More findings matched than one export holds; narrow the filters.")
        return "".join([
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            f"<title>Posture findings</title><style>{_STYLE}</style></head><body>",
            "<h1>CrowdSentinel posture findings</h1>",
            f"<p class=\"meta\">Tenant {_e(meta['tenant'])} · generated {_e(meta['generated_at'])} · "
            f"{self.count} findings · {self.kev} in CISA's known-exploited list · filters: {_e(meta['filters'])}</p>",
            _cards("By severity", self.severity, SEVERITY_ORDER), _cards("By state", self.state),
            _cards("By layer", self.layer), "".join(f'<p class="note">{_e(n)}</p>' for n in notes),
            "<div class=\"scroll\"><table><thead><tr>", "".join(f"<th>{h}</th>" for h in headers),
            "</tr></thead><tbody>", "".join(self.rows), "</tbody></table></div></body></html>\n",
        ])  # fmt: skip


def render(documents: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    """The report for `documents` (ECS with posture.risk); `meta`: tenant, generated_at, filters,
    truncated."""
    report = Report(meta)
    for document in documents:
        report.add(document)
    return report.html()
