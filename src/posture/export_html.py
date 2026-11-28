"""Findings as one self-contained HTML report: a severity dashboard, then a searchable, sortable,
filterable table, most severe first. Every value from a host or scanner is HTML-escaped (package
names, titles, paths are untrusted). The page loads nothing from the network — all CSS and script
are inline — and the script only ever reads the table's own text to filter and sort it; it never
evaluates finding data. The CSP says so: default-src 'none', only inline style and inline script.
"""

from __future__ import annotations

import html
from collections import Counter
from typing import Any

MAX_ROWS = 5_000  # beyond this the report says how many more the CSV or ECS export holds
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

_STYLE = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#57606a;--line:#d0d7de;--panel:#f6f8fa;--accent:#0969da;
  --crit:#a40e26;--high:#bc4c00;--med:#9a6700;--low:#1a7f37;--info:#57606a;--unknown:#6e7781}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--line:#30363d;
  --panel:#161b22;--accent:#4493f8;--crit:#ff7b72;--high:#ffa657;--med:#e3b341;--low:#3fb950;--info:#8b949e;--unknown:#8b949e}}
*{box-sizing:border-box}body{font:14px/1.45 system-ui,-apple-system,sans-serif;margin:0;color:var(--fg);background:var(--bg)}
.wrapper{max-width:1400px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 2px}h2{font-size:14px;margin:14px 0 6px;color:var(--muted);font-weight:600}
p.meta{color:var(--muted);margin:0 0 16px;overflow-wrap:anywhere}
.bar{display:flex;height:16px;border-radius:8px;overflow:hidden;margin:0 0 14px;background:var(--panel)}
.bar span{display:block}.bar .critical{background:var(--crit)}.bar .high{background:var(--high)}
.bar .medium{background:var(--med)}.bar .low{background:var(--low)}.bar .info{background:var(--info)}.bar .unknown{background:var(--unknown)}
.cards{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
.card{border:1px solid var(--line);border-radius:8px;padding:8px 14px;min-width:84px}
.card .k{color:var(--muted);font-size:12px;text-transform:capitalize}.card b{display:block;font-size:20px}
.toolbar{position:sticky;top:0;z-index:5;background:var(--bg);padding:10px 0;display:flex;flex-wrap:wrap;
  gap:8px;align-items:center;border-bottom:1px solid var(--line);margin-bottom:8px}
.toolbar input{flex:1 1 220px;min-width:180px;padding:7px 10px;border:1px solid var(--line);border-radius:6px;
  background:var(--bg);color:var(--fg);font:inherit}
.chip{cursor:pointer;user-select:none;border:1px solid var(--line);border-radius:999px;padding:4px 11px;font-size:12px;
  background:var(--panel);color:var(--fg)}
.chip[aria-pressed=false]{opacity:.4}.chip#kev[aria-pressed=true]{background:var(--crit);color:#fff;border-color:var(--crit)}
.chip.critical{border-color:var(--crit)}.chip.high{border-color:var(--high)}.chip.medium{border-color:var(--med)}
.chip.low{border-color:var(--low)}.chip.info{border-color:var(--info)}.chip.unknown{border-color:var(--unknown)}
.count{color:var(--muted);font-size:12px;margin-left:auto}
.scroll{overflow-x:auto;max-width:100%}table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;white-space:nowrap}
th{background:var(--panel);position:sticky;top:52px;cursor:pointer;user-select:none}
th.sorted-asc::after{content:" \\25B2";font-size:10px}th.sorted-desc::after{content:" \\25BC";font-size:10px}
tbody tr:nth-child(even){background:color-mix(in srgb,var(--panel) 45%,transparent)}
tbody tr:hover{background:color-mix(in srgb,var(--accent) 12%,transparent)}
td.wrap{white-space:normal;overflow-wrap:break-word;min-width:14em;max-width:38em}
td.id{white-space:normal;overflow-wrap:anywhere;min-width:9em;max-width:16em}
.badge{display:inline-block;padding:1px 9px;border-radius:999px;font-size:11px;font-weight:600;color:#fff;text-transform:capitalize}
.badge.critical{background:var(--crit)}.badge.high{background:var(--high)}.badge.medium{background:var(--med)}
.badge.low{background:var(--low)}.badge.info{background:var(--info)}.badge.unknown{background:var(--unknown)}
.kev{color:var(--crit);font-weight:600}.note{color:var(--muted);margin:12px 0}
.empty{padding:24px;text-align:center;color:var(--muted)}
"""

_SCRIPT = """
(function(){
  var q=document.getElementById('q'), tbody=document.getElementById('rows'),
      rows=[].slice.call(tbody.rows), count=document.getElementById('count'),
      kev=document.getElementById('kev'), empty=document.getElementById('empty'),
      ths=[].slice.call(document.querySelectorAll('th'));
  function sevOn(s){var c=document.querySelector('.chip[data-sev="'+s+'"]');return !c||c.getAttribute('aria-pressed')!=='false';}
  function apply(){
    var text=q.value.toLowerCase(), kevOnly=kev.getAttribute('aria-pressed')==='true', shown=0;
    rows.forEach(function(r){
      var ok=(!kevOnly||r.getAttribute('data-kev')==='1') && sevOn(r.getAttribute('data-sev'))
             && (text===''||r.textContent.toLowerCase().indexOf(text)>-1);
      r.style.display=ok?'':'none'; if(ok)shown++;
    });
    count.textContent=shown+' of '+rows.length+' shown'; empty.style.display=shown?'none':'';
  }
  q.addEventListener('input',apply);
  function toggle(el){el.setAttribute('aria-pressed',el.getAttribute('aria-pressed')==='true'?'false':'true');apply();}
  [].slice.call(document.querySelectorAll('.chip')).forEach(function(c){
    c.addEventListener('click',function(){toggle(c);});
    c.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();toggle(c);}});
  });
  var dir=1, last=-1;
  ths.forEach(function(th,i){th.addEventListener('click',function(){
    dir=(last===i)?-dir:1; last=i;
    ths.forEach(function(t){t.classList.remove('sorted-asc','sorted-desc');});
    th.classList.add(dir>0?'sorted-asc':'sorted-desc');
    rows.slice().sort(function(a,b){
      var ca=a.cells[i], cb=b.cells[i];
      var oa=ca.getAttribute('data-order'), ob=cb.getAttribute('data-order');
      var x,y;
      if(oa!==null&&ob!==null){x=parseFloat(oa);y=parseFloat(ob);}
      else{x=ca.textContent.trim().toLowerCase();y=cb.textContent.trim().toLowerCase();}
      return (x<y?-1:x>y?1:0)*dir;
    }).forEach(function(r){tbody.appendChild(r);});
  });});
  apply();
})();
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _issue(document: dict[str, Any]) -> tuple[str, str]:
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    severity = str(vulnerability.get("severity") or rule.get("severity") or "unknown").lower()
    if severity not in _RANK:  # an unknown scanner severity must not reach the data-sev/CSS/JS as-is
        severity = "unknown"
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
    kev = bool((risk.get("kev") or {}).get("listed"))
    rank = _RANK.get(severity, _RANK["unknown"])
    epss_order = epss if isinstance(epss, (int, float)) else -1
    cells = [
        f'<td class="sev" data-order="{rank}"><span class="badge {_e(severity)}">{_e(severity)}</span></td>',
        f"<td>{_e(posture['state'])}</td>",
        f"<td>{_e((document.get('host') or {}).get('name'))}</td>",
        f"<td>{_e(posture['layer'])}</td>",
        f'<td class="id">{_e(issue)}</td>',
        f'<td class="wrap">{_e(title)}</td>',
        f'<td class="wrap">{_e(" ".join(x for x in (package.get("name"), package.get("version")) if x))}</td>',
        f'<td class="id">{_e(fix)}</td>',
        f'<td class="kev">{"yes" if kev else ""}</td>',
        f'<td data-order="{epss_order}">{_e(f"{epss:.3f}" if isinstance(epss, (int, float)) else "")}</td>',
        f"<td>{_e(((risk.get('ssvc') or {}).get('decision')) or '')}</td>",
        f"<td>{_e(due)}</td>",
    ]
    return f'<tr data-sev="{_e(severity)}" data-kev="{1 if kev else 0}">' + "".join(cells) + "</tr>"


def _cards(title: str, counts: Counter, order: tuple[str, ...] = ()) -> str:
    keys = [k for k in order if k in counts] + sorted(k for k in counts if k not in order)
    cards = "".join(f'<div class="card"><span class="k">{_e(k)}</span><b>{counts[k]}</b></div>' for k in keys)
    return f'<h2>{_e(title)}</h2><div class="cards">{cards or "<div class=card>none<b>0</b></div>"}</div>'


def _bar(severity: Counter) -> str:
    total = sum(severity.values()) or 1
    segs = [
        f'<span class="{_e(s)}" style="width:{severity[s] / total * 100:.4f}%" title="{_e(s)}: {severity[s]}"></span>'
        for s in SEVERITY_ORDER
        if severity.get(s)
    ]
    return f'<div class="bar">{"".join(segs)}</div>'


def _chips(severity: Counter) -> str:
    present = [s for s in SEVERITY_ORDER if severity.get(s)]
    chips = "".join(
        f'<span class="chip {_e(s)}" data-sev="{_e(s)}" aria-pressed="true" role="button" '
        f'tabindex="0">{_e(s)} {severity[s]}</span>'
        for s in present
    )
    return chips + '<span class="chip" id="kev" aria-pressed="false" role="button" tabindex="0">KEV only</span>'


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
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
            "style-src 'unsafe-inline'; script-src 'unsafe-inline'\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            f"<title>Posture findings</title><style>{_STYLE}</style></head><body><div class=\"wrapper\">",
            "<h1>CrowdSentinel posture findings</h1>",
            f"<p class=\"meta\">Tenant {_e(meta['tenant'])} · generated {_e(meta['generated_at'])} · "
            f"{self.count} findings · {self.kev} in CISA's known-exploited list · filters: {_e(meta['filters'])}</p>",
            _bar(self.severity),
            _cards("By severity", self.severity, SEVERITY_ORDER), _cards("By state", self.state),
            _cards("By layer", self.layer), "".join(f'<p class="note">{_e(n)}</p>' for n in notes),
            "<div class=\"toolbar\"><input id=\"q\" type=\"search\" placeholder=\"Filter findings "
            "(host, CVE, package, title)\" aria-label=\"Filter findings\">",
            _chips(self.severity), "<span class=\"count\" id=\"count\"></span></div>",
            "<div class=\"scroll\"><table><thead><tr>", "".join(f"<th>{h}</th>" for h in headers),
            "</tr></thead><tbody id=\"rows\">", "".join(self.rows), "</tbody></table></div>",
            "<div class=\"empty\" id=\"empty\" style=\"display:none\">No findings match the filters.</div>",
            f"<script>{_SCRIPT}</script></div></body></html>\n",
        ])  # fmt: skip


def render(documents: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    """The report for `documents` (ECS with posture.risk); `meta`: tenant, generated_at, filters,
    truncated."""
    report = Report(meta)
    for document in documents:
        report.add(document)
    return report.html()
