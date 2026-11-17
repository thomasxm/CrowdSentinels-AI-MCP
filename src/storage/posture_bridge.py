"""The IR side of the IR <-> posture bridge (plan §15): hand an investigation's hosts to posture
(src/shared/handoff_schema.py), and read posture's answer back into the investigation.

The analyst names the hosts posture should examine (the organisation's own: the investigation's
hostname IoCs are candidates, never sent by default) and the hints (CVE ids, ATT&CK technique
ids, package names). Raw IoCs are never part of a handoff.

Posture's report comes back as context, not evidence. Each host's summary becomes an analyst
note, and the full report is kept beside the handoffs. IR never imports posture's code: the
contract and the report file are the whole interface.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.shared.handoff_schema import Handoff

MAX_REPORT_BYTES = 16 << 20
REPORT_LABEL = "posture context, not evidence"


class BridgeError(ValueError):
    pass


def _private_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)


def candidate_hosts(manager: Any, investigation_id: str | None = None) -> list[str]:
    """The investigation's hostname IoCs: hosts the analyst may choose to hand to posture."""
    investigation = manager._get_investigation(investigation_id)
    if investigation is None:
        raise BridgeError("no such investigation (or none active)")
    return sorted(
        {ioc.value for ioc in investigation.iocs.iocs if str(getattr(ioc.type, "value", ioc.type)) == "hostname"}
    )


def export_handoff(manager: Any, hosts: list[dict[str, Any]], *, investigation_id: str | None = None,
                   cves: list[str] | None = None, techniques: list[str] | None = None,
                   packages: list[str] | None = None, created_by: str, out_dir: Path) -> dict[str, Any]:  # fmt: skip
    """Write a handoff for posture (validated against the shared contract, 0600) and note it."""
    investigation = manager._get_investigation(investigation_id)
    if investigation is None:
        raise BridgeError("no such investigation (or none active)")
    identifier = investigation.manifest.id
    now = datetime.now(timezone.utc)
    data = {"handoff_version": 1, "investigation_id": identifier, "created_at": now.isoformat(),
            "created_by": created_by, "hosts": hosts,
            "hints": {"cves": cves or [], "techniques": techniques or [], "packages": packages or []}}  # fmt: skip
    try:
        handoff = Handoff.model_validate(data)
    except ValueError as exc:
        raise BridgeError(f"not a valid handoff: {exc}") from None
    path = out_dir / f"{identifier}-{now.strftime('%Y%m%dT%H%M%SZ')}.json"
    _private_write(path, handoff.model_dump_json(indent=1).encode())
    manager.add_analyst_note(f"Handoff to posture written: {len(handoff.hosts)} host(s), "
                             f"{len(handoff.hints.cves)} CVE hint(s): {path}", identifier)  # fmt: skip
    return {"file": str(path), "investigation_id": identifier, "hosts": len(handoff.hosts),
            "next": f"on the posture controller: crowdsentinel posture handoff import {path.name}"}  # fmt: skip


def _host_line(row: dict[str, Any]) -> str:
    named = (
        row["as_named"].get("name") or row["as_named"].get("fqdn") or ",".join(row["as_named"].get("addresses") or [])
    )
    if not row.get("matched"):
        return f"{named}: not in posture's inventory"
    parts = []
    for m in row["matched"]:
        cves = sorted(c for c, found in (m.get("hinted_cves") or {}).items() if found)
        packages = sorted(f"{n} {v[0]}" for n, v in (m.get("packages") or {}).items() if v)
        scope = "in scope" if m.get("in_scope") else "not admitted by posture's scope"
        parts.append(f"{m.get('host')} ({scope}): {m.get('active', 0)} active findings; hinted CVEs present: "
                     f"{', '.join(cves) or 'none'}; hinted packages: {', '.join(packages) or 'none'}; "
                     f"integrity leads: {m.get('integrity_leads', 0)}")  # fmt: skip
    return f"{named}: " + " | ".join(parts)


def import_report(manager: Any, source: Path, keep_dir: Path) -> dict[str, Any]:
    """Read posture's handoff report into its investigation: a note per host, labelled as context."""
    raw = source.read_bytes()
    if len(raw) > MAX_REPORT_BYTES:
        raise BridgeError(f"{source}: larger than {MAX_REPORT_BYTES} bytes")
    try:
        report = json.loads(raw)
    except ValueError as exc:
        raise BridgeError(f"{source}: not JSON ({exc})") from None
    if (
        not isinstance(report, dict)
        or report.get("report_version") != 1
        or not str(report.get("label", "")).startswith(REPORT_LABEL)
    ):
        raise BridgeError(f"{source}: not a posture handoff report (report_version 1, labelled as posture context)")
    identifier = str(report.get("investigation_id", ""))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", identifier):
        raise BridgeError(f"{source}: no valid investigation_id")
    if manager._get_investigation(identifier) is None:
        raise BridgeError(f"{source}: investigation {identifier} is not in this IR store")
    rows = [r for r in report.get("hosts", []) if isinstance(r, dict) and isinstance(r.get("as_named"), dict)]
    kept = keep_dir / "reports" / f"{identifier}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.json"
    _private_write(kept, raw)
    for row in rows:
        manager.add_analyst_note(f"[{REPORT_LABEL}] {_host_line(row)}"[:2000], identifier)
    return {"investigation_id": identifier, "hosts": len(rows), "kept": str(kept),
            "generated_at": report.get("generated_at"), "notes_added": len(rows)}  # fmt: skip
