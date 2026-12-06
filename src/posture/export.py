"""`crowdsentinel posture export`: findings for other tools and people (MCP: `posture_export`).

Formats:
- `ecs`: one ECS JSON document per line, as the Elasticsearch store receives them.
- `csv`: one row per finding, for spreadsheets.
- `ocsf`: one OCSF event per line (src/posture/export_ocsf.py), for security data lakes.
- `html`: a self-contained, searchable/sortable report (src/posture/export_html.py).
- `sarif`: one SARIF 2.1.0 log (src/posture/export_sarif.py), for GitHub/GitLab code-scanning.
- `xml`: one vendor-neutral XML document (src/posture/export_xml.py).
- `defectdojo`: one DefectDojo import document.
- `junit`: one JUnit XML document (src/posture/export_junit.py), for CI "test results" tabs
  (Jenkins, GitLab CI, GitHub Actions, Azure DevOps).

Every finding carries its risk: KEV, EPSS, SSVC and its due date (risk.sla_policy). The same filters as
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
import os
import secrets
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, BinaryIO

from src.posture.config.loader import load_posture_config
from src.posture.errors import PostureError
from src.posture.export_dojo import finding as dojo_finding
from src.posture.export_html import Report as HtmlReport
from src.posture.export_junit import JUnitReport
from src.posture.export_ocsf import event as ocsf_event
from src.posture.export_sarif import SarifReport
from src.posture.export_xml import ROOT_CLOSE
from src.posture.export_xml import finding_element as xml_finding
from src.posture.export_xml import root_open as xml_root_open
from src.posture.findings.store import Filters, FindingsStore
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry

FORMATS = ("ecs", "csv", "ocsf", "html", "defectdojo", "sarif", "xml", "junit")
EXTENSIONS = {"ecs": "ndjson", "csv": "csv", "ocsf": "ndjson", "html": "html", "defectdojo": "json",
              "sarif": "sarif", "xml": "xml", "junit": "xml"}  # fmt: skip
MAX_FINDINGS = 100_000
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
CSV_COLUMNS = ("fingerprint", "state", "severity", "layer", "host_name", "host_id", "issue", "title", "package",
               "package_version", "fixed_in", "fix_available", "kev", "epss", "ssvc", "due", "first_seen",
               "last_seen", "fixed_at", "scanners")  # fmt: skip


def _safe_cell(value: Any) -> str:
    """A CSV cell no spreadsheet runs: one whose first character after any whitespace, byte-order
    mark or NUL is = + - @ (or a tab, CR) gets an apostrophe."""
    text = "" if value is None else str(value)
    lead = text.lstrip().lstrip("\x00\ufeff\u200b").lstrip()
    return "'" + text if text.startswith(_FORMULA_START) or lead.startswith(_FORMULA_START) else text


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


def _line(item: dict[str, Any]) -> bytes:
    return (json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _csv_line(cells: Any) -> bytes:
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerow(cells)
    return buffer.getvalue().encode("utf-8")


class _Sink:
    """Counts and hashes what is written, and remembers how far it got."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream, self.bytes, self.hash = stream, 0, hashlib.sha256()

    def write(self, data: bytes) -> None:
        self.stream.write(data)
        self.bytes += len(data)
        self.hash.update(data)


def _line_bytes(fmt: str, document: dict[str, Any], meta: dict[str, Any]) -> bytes | None:
    """The bytes for one finding in a streaming line/element format, or None for an accumulating one
    (html, sarif) or the specially-framed defectdojo."""
    if fmt == "ecs":
        return _line(document)
    if fmt == "ocsf":
        return _line(ocsf_event(document, meta["tenant"], meta["version"]))
    if fmt == "csv":
        return _csv_line(_csv_row(document))
    if fmt == "xml":
        return xml_finding(document)
    return None


def _accumulator(fmt: str, meta: dict[str, Any]) -> Any:
    """The accumulator a format needs (html, sarif, junit), or None for a streaming one."""
    return {"html": HtmlReport, "sarif": SarifReport, "junit": JUnitReport}.get(fmt, lambda _: None)(meta)


def _write(fmt: str, documents: Iterable[dict[str, Any]], meta: dict[str, Any], sink: _Sink) -> int:
    """Write `documents` in `fmt` as they come; the number written."""
    count = 0
    accumulator = _accumulator(fmt, meta)
    preamble = {
        "csv": lambda: _csv_line(CSV_COLUMNS),
        "xml": lambda: xml_root_open(meta),  # one XML document, streamed a finding at a time
        "defectdojo": lambda: json.dumps({"name": "CrowdSentinel posture", "type": "CrowdSentinel posture",
                                          "version": meta.get("version")})[:-1].encode() + b', "findings": [',
    }  # fmt: skip
    if fmt in preamble:
        sink.write(preamble[fmt]())
    for document in documents:
        count += 1
        if fmt == "defectdojo":  # one JSON document, written a finding at a time
            sink.write((b",\n" if count > 1 else b"\n") + json.dumps(dojo_finding(document), sort_keys=True).encode())
            continue
        line = _line_bytes(fmt, document, meta)
        if line is not None:
            sink.write(line)
        elif accumulator is not None:
            accumulator.add(document)
    if accumulator is not None:
        sink.write((accumulator.html() if fmt == "html" else accumulator.text()).encode("utf-8"))
    if fmt == "xml":
        sink.write(ROOT_CLOSE)
    if fmt == "defectdojo":
        sink.write(b"\n]}\n")
    return count


def render(fmt: str, documents: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    """The whole export as text (small exports and tests)."""
    if fmt not in FORMATS:
        raise PostureError(f"unknown export format {fmt!r} (one of {', '.join(FORMATS)})")
    buffer = io.BytesIO()
    _write(fmt, documents, meta, _Sink(buffer))
    return buffer.getvalue().decode("utf-8")


def _csv(documents: list[dict[str, Any]]) -> str:
    return render("csv", documents, {})


@contextmanager
def _matching(ctx: Any, filters: Filters, wanted: Any) -> Iterator[tuple[Iterator[dict[str, Any]], bool, str]]:
    """(the findings with their risk, read as they are written; whether more matched than
    MAX_FINDINGS; tenant)."""
    from src.posture.enrich.risk import Enricher
    from src.posture.enrich.views import keep

    config = load_posture_config(ctx.home).config
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        yield iter(()), False, config.tenant
        return
    filters = replace(filters, offset=0)
    truncated = store.count_matching(config.tenant, filters) > MAX_FINDINGS
    now = ctx.now()
    with Enricher(ctx.home, config, now) as enricher:
        found = (enricher.enrich(d) for d in store.iter_matching(config.tenant, filters, MAX_FINDINGS))
        yield (d for d in found if keep(d, wanted, now)), truncated, config.tenant


def _target(ctx: Any, fmt: str, target: Path | None, force: bool, now: Any) -> Path:
    if target is None:
        name = f"findings-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}.{EXTENSIONS[fmt]}"
        return ensure_private_dir(ctx.home.root / "exports") / name
    path = target.absolute()
    if path.is_symlink():
        raise PostureError(f"{path} is a symbolic link: give the file itself")
    if path.is_dir():
        raise PostureError(f"{path} is a directory: give a file name")
    if path.exists() and not force:
        raise PostureError(f"{path} exists: give another name, or --force to replace it")
    if not path.parent.is_dir():
        raise PostureError(f"{path.parent} does not exist")
    return path


def _place(temp: Path, path: Path, force: bool) -> None:
    """The finished file at `path`; without force, never over a file that appeared meanwhile."""
    if force:
        os.replace(temp, path)
        return
    try:
        os.link(temp, path)  # fails if `path` exists: no clobbering
    except FileExistsError:
        raise PostureError(f"{path} appeared while exporting: nothing replaced") from None
    temp.unlink()


def export(ctx: Any, actor: str, fmt: str, filters: Filters, wanted: Any, *, target: Path | None = None,  # noqa: PLR0913 - the CLI's --file, --force and stdout
           stream: BinaryIO | None = None, force: bool = False) -> dict[str, Any]:  # fmt: skip
    """Write the export to `stream` (standard output) or to a file: `target`, else
    `<home>/exports/findings-<time>.<ext>` (0600). Findings are read, enriched and written a
    batch at a time. Ledgered once delivered; output cut short is ledgered as incomplete."""
    from src.version import __version__

    if fmt not in FORMATS:
        raise PostureError(f"unknown export format {fmt!r} (one of {', '.join(FORMATS)})")
    now = ctx.now()
    path = None if stream is not None else _target(ctx, fmt, target, force, now)
    temp = None
    with _matching(ctx, filters, wanted) as (documents, truncated, tenant):
        meta = {"tenant": tenant, "generated_at": now.isoformat(), "version": __version__, "truncated": truncated,
                "filters": _describe(filters, wanted)}  # fmt: skip
        summary = {"format": fmt, "truncated": truncated, "tenant": tenant, "filters": meta["filters"],
                   "destination": "stdout" if path is None else str(path)}  # fmt: skip
        if path is None:
            sink = _Sink(stream)  # type: ignore[arg-type]
            try:
                count = _write(fmt, documents, meta, sink)
                stream.flush()  # type: ignore[union-attr]
            except OSError:
                _ledger(ctx, actor, {**summary, "findings": None, "bytes": sink.bytes, "complete": False,
                                     "sha256": sink.hash.hexdigest()})  # fmt: skip
                raise
        else:
            fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
            temp = Path(name)
            try:
                with os.fdopen(fd, "wb") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    sink = _Sink(handle)
                    count = _write(fmt, documents, meta, sink)
                    handle.flush()
                    os.fsync(handle.fileno())
                replaced = path.exists()
                _place(temp, path, force)
            except BaseException:
                temp.unlink(missing_ok=True)
                raise
            summary["replaced"] = replaced
    summary = {**summary, "findings": count, "bytes": sink.bytes, "sha256": sink.hash.hexdigest(), "complete": True}
    _ledger(ctx, actor, summary)
    return summary


def _ledger(ctx: Any, actor: str, summary: dict[str, Any]) -> None:
    keys = ("format", "findings", "truncated", "sha256", "bytes", "filters", "complete", "replaced")
    append_entry(ctx.home.ledger_file, actor=actor, action="findings_export", subject=summary["destination"],
                 detail={k: summary[k] for k in keys if k in summary})  # fmt: skip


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
