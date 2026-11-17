"""IR -> posture handoffs (src/shared/handoff_schema.py), and posture's answer.

1. `posture handoff import FILE` (MCP `posture_handoff_import`) validates an investigation's
   handoff, keeps it under `<home>/handoffs/`, and records it in the ledger. A later handoff for the
   same investigation replaces it; an older one is refused (a replay).
2. `handoff:<investigation>` selects the inventory hosts it names, for any command:
   `posture scan handoff:INV-1`, `posture check-access handoff:INV-1`.
   The scope guard and IR holds still apply. A handoff never widens the scope, and a held host
   still needs the investigation acknowledged.
3. `posture handoff report INV-1 [--file F]` (MCP `posture_handoff_report`) answers IR. For each
   host IR named, it gives:
   - whether posture knows it, and whether the scope admits it;
   - its active findings by severity, and those in CISA KEV;
   - each hinted CVE found on it;
   - the installed version of each hinted package;
   - its integrity leads;
   - when it was last scanned.
   It is labelled as posture context, not evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.posture.errors import PostureError
from src.posture.findings.models import ACTIVE_STATES
from src.posture.holds import identifies
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.setup.files import atomic_write
from src.shared.handoff_schema import MAX_HANDOFF_BYTES, Handoff

LABEL = ("posture context, not evidence: what posture's scans recorded about these hosts. A compromised host "
         "can show or hide anything to a scanner.")  # fmt: skip
MAX_REPORT_FINDINGS = 500  # per host: the counts are exact, the hinted-CVE lists capped


class HandoffError(PostureError):
    pass


def _path(home: Any, investigation_id: str) -> Path:
    return home.root / "handoffs" / f"{investigation_id}.json"


def parse(content: bytes, origin: str) -> Handoff:
    if len(content) > MAX_HANDOFF_BYTES:
        raise HandoffError(f"{origin}: larger than {MAX_HANDOFF_BYTES} bytes")
    try:
        return Handoff.model_validate(json.loads(content))
    except (ValueError, ValidationError) as exc:
        first = exc.errors()[0] if isinstance(exc, ValidationError) else {"loc": (), "msg": str(exc)}
        where = ".".join(str(p) for p in first.get("loc", ())) or "document"
        raise HandoffError(f"{origin}: not a valid handoff ({where}: {first.get('msg')})") from None


def load(home: Any, investigation_id: str) -> Handoff:
    path = _path(home, investigation_id)
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise HandoffError(f"no handoff imported for {investigation_id!r} (`posture handoff import FILE`)") from None
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
        raise HandoffError(f"{path} must be a private regular file owned by this user")
    return parse(path.read_bytes(), str(path))


def import_handoff(ctx: Any, content: bytes, source: str, actor: str) -> dict[str, Any]:
    handoff = parse(content, source)
    path = _path(ctx.home, handoff.investigation_id)
    status = "imported"
    if path.exists():
        current = load(ctx.home, handoff.investigation_id)
        if handoff.created_at < current.created_at:
            raise HandoffError(f"{source}: older than the handoff already imported for {handoff.investigation_id} "
                               f"({current.created_at.isoformat()}): refused as a replay")  # fmt: skip
        if handoff == current:
            status = "already_imported"
        elif handoff.created_at == current.created_at:
            raise HandoffError(f"{source}: same time as the imported handoff but different content: refused")
    digest = hashlib.sha256(content).hexdigest()
    if status == "imported":
        ensure_private_dir(path.parent)
        atomic_write(path, handoff.model_dump_json(indent=1).encode())
        hints = handoff.hints
        append_entry(ctx.home.ledger_file, actor=actor, action="handoff_imported", subject=handoff.investigation_id,
                     detail={"created_by": handoff.created_by, "created_at": handoff.created_at.isoformat(),
                             "hosts": len(handoff.hosts), "cves": list(hints.cves[:50]),
                             "techniques": list(hints.techniques[:50]), "packages": list(hints.packages[:50]),
                             "sha256": digest, "source": source[:300]})  # fmt: skip
    return {"investigation_id": handoff.investigation_id, "status": status, "hosts": len(handoff.hosts),
            "hints": {k: len(v) for k, v in handoff.hints.model_dump().items()},
            "selector": f"handoff:{handoff.investigation_id}", "sha256": digest}  # fmt: skip


def list_handoffs(ctx: Any) -> dict[str, Any]:
    directory = ctx.home.root / "handoffs"
    rows = []
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else ():
        try:
            handoff = load(ctx.home, path.stem)
            rows.append({"investigation_id": handoff.investigation_id, "created_at": handoff.created_at.isoformat(),
                         "created_by": handoff.created_by, "hosts": len(handoff.hosts),
                         "selector": f"handoff:{handoff.investigation_id}"})  # fmt: skip
        except PostureError as exc:
            rows.append({"investigation_id": path.stem, "problem": str(exc)})
    return {"handoffs": rows}


def _exact(named: Any, host: Any) -> bool:
    from src.posture.holds import _identifiers, _split

    if named.id and named.id.lower() == host.host_id.lower():
        return True
    names, addresses = _split((named.name, named.fqdn, *named.addresses))
    known_names, known_addresses = _identifiers(host)
    return bool(names & known_names or addresses & known_addresses)


def matched(named: Any, hosts: Any) -> list[Any]:
    """The inventory hosts a named host is: exact matches (id, name, FQDN, address); else the one
    host whose short name matches. Never several by short name: `web` must not select every web*."""
    exact = [h for h in hosts if _exact(named, h)]
    if exact:
        return exact
    loose = [h for h in hosts if identifies(named, h)]
    return loose if len(loose) == 1 else []


def members(home: Any, investigation_id: str, hosts: Any) -> frozenset[str]:
    """The inventory host names the handoff names (for the `handoff:` selector)."""
    handoff = load(home, investigation_id)
    return frozenset(h.name for named in handoff.hosts for h in matched(named, hosts))


def _findings(ctx: Any, tenant: str, host: Any, handoff: Handoff) -> dict[str, Any]:
    from src.posture.findings.store import Filters, FindingsStore

    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return {"active": 0, "by_severity": {}, "hinted_cves": {}, "integrity_leads": 0}
    active = store.query(tenant, Filters(hosts=(host.host_id,), states=ACTIVE_STATES, limit=1))
    hinted: dict[str, list[dict[str, Any]]] = {}
    for cve in handoff.hints.cves:
        found = store.query(tenant, Filters(hosts=(host.host_id,), issue=cve, states=ACTIVE_STATES,
                                            limit=MAX_REPORT_FINDINGS))["findings"]  # fmt: skip
        hinted[cve] = [{"package": (f.get("package") or {}).get("name"), "version": (f.get("package") or {}).get("version"),
                        "severity": (f.get("vulnerability") or {}).get("severity"), "state": f["posture"]["state"],
                        "fixed_in": ((f["posture"].get("fix") or {}).get("version"))} for f in found]  # fmt: skip
    leads = store.query(tenant, Filters(hosts=(host.host_id,), layers=("integrity",), states=ACTIVE_STATES, limit=1))
    return {"active": active["total"], "by_severity": active["counts"]["by_severity"], "hinted_cves": hinted,
            "integrity_leads": leads["total"]}  # fmt: skip


def _installed(ctx: Any, host: Any, names: tuple[str, ...]) -> dict[str, Any]:
    """The stored inventory's version of each hinted package (None: not installed when last scanned)."""
    from src.posture import sboms

    record = sboms.load(ctx.home, host.host_id)
    if record is None or not names:
        return {"inventory_at": record.collected_at.isoformat() if record else None, "packages": {}}
    path = sboms.sbom_file(ctx.home, host.host_id, "trivy")
    components = json.loads(path.read_bytes()).get("components", []) if path.is_file() else []
    versions: dict[str, list[str]] = {}
    for component in components:
        if component.get("name") in names:
            versions.setdefault(component["name"], []).append(str(component.get("version")))
    return {"inventory_at": record.collected_at.isoformat(), "packages": {n: versions.get(n) for n in names}}


def report(ctx: Any, investigation_id: str, actor: str, target: Path | None = None) -> dict[str, Any]:
    """Posture's answer to a handoff; written to `target` (0600) when given, and ledgered."""
    from src.posture.config.loader import load_posture_config
    from src.posture.service import _select

    handoff = load(ctx.home, investigation_id)
    tenant = load_posture_config(ctx.home).config.tenant
    selection = _select(ctx, f"handoff:{investigation_id}")
    admitted = {a.host.name: a for a in selection.result.admitted}
    refused = {r.host.name: list(r.reasons) for r in selection.result.refused}
    rows = []
    for named in handoff.hosts:
        found = matched(named, selection.hosts)
        row: dict[str, Any] = {"as_named": named.model_dump(exclude={"reason"}), "reason": named.reason,
                               "matched": [], "known_to_posture": bool(found)}  # fmt: skip
        if not found and sum(1 for h in selection.hosts if identifies(named, h)) > 1:
            row["ambiguous"] = "its short name matches several inventory hosts: name it fully"
        for host in found:
            entry: dict[str, Any] = {"host": host.name, "host_id": host.host_id, "in_scope": host.name in admitted,
                                     "refused": refused.get(host.name, [])}  # fmt: skip
            entry.update(_findings(ctx, tenant, host, handoff))
            entry.update(_installed(ctx, host, handoff.hints.packages))
            row["matched"].append(entry)
        rows.append(row)
    result = {"label": LABEL, "report_version": 1, "investigation_id": investigation_id, "tenant": tenant,
              "generated_at": ctx.now().isoformat(), "handoff_created_at": handoff.created_at.isoformat(),
              "hints": handoff.hints.model_dump(), "hosts": rows,
              "selector": f"handoff:{investigation_id}"}  # fmt: skip
    content = json.dumps(result, indent=1, sort_keys=True).encode()
    if target is not None:
        atomic_write(target, content)
        result = {**result, "file": str(target)}
    append_entry(ctx.home.ledger_file, actor=actor, action="handoff_reported", subject=investigation_id,
                 detail={"sha256": hashlib.sha256(content).hexdigest(), "hosts": len(rows),
                         "file": str(target) if target else None})  # fmt: skip
    return result
