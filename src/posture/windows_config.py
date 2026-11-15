"""The Windows half of `posture scan --layer config` (plan §7.3, P4): HardeningKitty's finding
lists, evaluated on the controller from registry values the scan identity reads.

The lists come from the pinned content pack `hardeningkitty` (src/posture/toolstore/content.py),
each checked against HardeningKitty's own manifest. `benchmarks.windows_family` picks Microsoft's
security baselines (`msft`, the default: member server and domain controller lists) or the CIS
benchmarks (`cis`, at `benchmarks.windows_levels`; L2 includes L1); the host's build, product type
and installation type pick the release's list, and a host with no list for its release is not
run (posture never applies another release's list). One run reads every value the family's lists
name (collect_windows_config.yml), so the hosts of one run are judged on their own, and whatever a
host sends gives a row, never an exception that stops the others. Findings: scanner
`hardeningkitty`, layer `config`. A host is complete when every Registry check of its list was
read; checks that need an administrator (other methods, and keys Windows opens to administrators
only) are counted, never evaluated (src/posture/scanners/hardeningkitty.py). As with OpenSCAP
profiles, a complete run under another list (another family, a newer baseline) retires the
findings that list does not check: posture tracks what the configured baseline measures.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.inventory.models import Host
from src.posture.scanners import hardeningkitty as hk
from src.posture.service import PostureError, ServiceContext, _recorded_run, content_store, ingest_batch

PLAYBOOK = "collect_windows_config.yml"
SCANNER = "hardeningkitty"
# row, findings, coverage, the list chosen for the host (None when none was)
Judged = tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None, hk.FindingList | None]


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "config", "status": status, "detail": detail,
            "findings": {hk.LAYER: count} if count else {}}  # fmt: skip


class _Lists:
    """The family's lists from the pack, parsed once per (list, role)."""

    def __init__(self, raw: dict[str, bytes], family: str, levels: tuple[str, ...]) -> None:
        self.raw, self.family, self.levels = raw, family, levels
        self._parsed: dict[tuple[str, str], hk.FindingList] = {}

    def get(self, name: str, role: str) -> hk.FindingList:
        if (name, role) not in self._parsed:
            self._parsed[(name, role)] = hk.parse_list(name, self.family, self.raw[name], self.levels, role)
        return self._parsed[(name, role)]

    def every(self) -> list[hk.FindingList]:
        """Each list for every role it can be chosen for (what one run reads covers them all)."""
        return [self.get(name, role) for name in sorted(self.raw)
                for role in (("member", "dc") if "_server_" in name else ("client",))]  # fmt: skip


def _judge(lists: _Lists, host: Host, outputs: dict[str, Any]) -> Judged:
    collected = outputs.get("registry") or {}
    if collected.get("truncated"):
        return _row(host, "failed", "the host's answer is larger than posture reads"), [], None, None
    try:  # whatever the host sent, a row for it and never an exception that stops the other hosts
        identity, reads = hk.parse_collected(str(collected.get("stdout") or ""))
    except hk.HardeningKittyError as exc:
        return _row(host, "failed", str(exc)), [], None, None
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        return _row(host, "failed", f"the host's answer could not be read ({type(exc).__name__})"), [], None, None
    name = hk.list_file(lists.family, identity["build"], identity["role"])
    release = f"{identity['product_name'] or 'Windows'} build {identity['build']} ({identity['role']})"
    if name is None or name not in lists.raw:
        other = [f for f in hk.FAMILIES if f != lists.family and hk.list_file(f, identity["build"], identity["role"])]
        hint = f"; it has a {other[0]} list: benchmarks.windows_family: {other[0]}" if other else ""
        detail = f"{release}: HardeningKitty has no {lists.family} list for this release{hint}"
        return _row(host, "not_run", detail), [], None, None
    try:
        flist = lists.get(name, identity["role"])
        evaluation = hk.evaluate(flist, reads)
        found = hk.findings(host.host_id, flist, evaluation)
    except hk.HardeningKittyError as exc:
        return _row(host, "failed", str(exc)), [], None, None
    complete = evaluation.unread == 0
    note = "" if complete else f"; partial: {evaluation.unread} values the scan identity could not read"
    detail = (f"{release}, {flist.name.removeprefix('finding_list_')}: {len(found)} failed, {evaluation.passed} passed "
              f"of {len(flist.checks)} registry checks; {flist.not_assessed} need an administrator (not assessed)"
              f"{note}")  # fmt: skip
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": hk.LAYER, "complete": complete}
    return _row(host, "scanned" if complete else "partial", detail, len(found)), found, coverage, flist


def _lists(ctx: ServiceContext) -> tuple[_Lists, str]:
    """(the configured family's lists, the pack's version); raises PostureError."""
    settings = load_posture_config(ctx.home).config.benchmarks
    store = content_store(ctx)
    archive = store.archive_bytes(hk.PACK)
    pack = store.lock.content[hk.PACK]
    try:
        raw = hk.read_pack(archive, pack.root, hk.candidate_files(settings.windows_family))
    except (hk.HardeningKittyError, OSError, EOFError) as exc:  # tarfile errors are OSError subclasses
        raise PostureError(f"the HardeningKitty pack cannot be used: {exc}") from exc
    return _Lists(raw, settings.windows_family, settings.windows_levels), pack.version


def _ingest(ctx: ServiceContext, run_id: str, version: str, actor: str, findings: list, coverage: list) -> dict:
    batch = {"batch_version": 1, "run_id": f"{run_id}-{SCANNER}", "scanner": {"name": SCANNER, "version": version},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} ({SCANNER})",
                           actor, sync=False)  # fmt: skip
        return {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        return {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}


def scan_windows_config(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of `config`."""
    try:
        lists, version = _lists(ctx)
        reads = hk.queries(lists.every())
    except PostureError as exc:
        return {"status": "not_run"}, str(exc), [_row(h, "not_run", str(exc)) for h in hosts], {}
    encoded = base64.b64encode(json.dumps({"q": reads}, sort_keys=True).encode()).decode()
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor,
                                     {"posture_collect_registry_queries": encoded})  # fmt: skip
    rows = [{**r.to_dict(), "layer": "config"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    findings, coverage, chosen = [], [], []
    for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
        row, found, covered, flist = _judge(lists, host, outcome.outputs.get(host.name, {}))
        rows.append(row)
        findings += found
        coverage += [covered] if covered else []
        chosen += [(host, flist)] if flist is not None and host.has_audit_identity else []
    ingested = _ingest(ctx, outcome.run_id, version, actor, findings, coverage) if coverage else {}
    summary = outcome.summary()
    if chosen:  # the administrator half, on hosts that name an audit identity (src/posture/windows_audit.py)
        from src.posture import windows_audit

        try:  # the registry half is ingested already: an audit failure must not discard its rows
            audit_summary, audit_warning, notes, more = windows_audit.run(ctx, selection, chosen, actor, version)
        except (PostureError, OSError, ValueError) as exc:
            failed = {"detail": f"administrator checks: the audit run failed ({' '.join(str(exc).split())[:200]})",
                      "complete": False, "count": 0}  # fmt: skip
            audit_summary, audit_warning, notes, more = (
                {"status": "error"},
                None,
                {h.name: failed for h, _ in chosen},
                {},
            )
        rows = [_with_note(row, notes.get(row["host"])) for row in rows]
        summary, ingested = {**summary, "audit_run": audit_summary}, {**ingested, **more}
        warning = "; ".join(w for w in (warning, audit_warning) if w) or None
    return summary, warning, rows, ingested


def _with_note(row: dict[str, Any], note: dict[str, Any] | None) -> dict[str, Any]:
    """The host's config row with what its administrator checks found."""
    if note is None:
        return row
    count = row["findings"].get(hk.LAYER, 0) + note["count"]
    status = row["status"] if note["complete"] or row["status"] != "scanned" else "partial"
    detail = str(row["detail"]).replace("need an administrator (not assessed)", "need an administrator")
    return {**row, "status": status, "detail": f"{detail}; {note['detail']}",
            "findings": {hk.LAYER: count} if count else {}}  # fmt: skip
