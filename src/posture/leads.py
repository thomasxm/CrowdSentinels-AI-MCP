"""Integrity leads for IR (plan §15.4): `posture leads export`.

Active findings in the integrity layer (unowned SUID files, package files that differ from the
package database, and later unexpected accounts, keys and services) are written to a handoff file
IR imports explicitly. Each lead says what was seen where and since when; the file is labelled
"posture leads, not evidence": a compromised host can show or hide anything to a scanner.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.findings.store import Filters, FindingsStore
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.service import ServiceContext
from src.posture.setup.files import atomic_write

FORMAT = "crowdsentinel-posture-leads"
MAX_LEADS = 10_000


def _leads(ctx: ServiceContext, tenant: str) -> list[dict[str, Any]]:
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return []
    found, offset = [], 0
    while offset < MAX_LEADS:
        page = store.query(tenant, Filters(layers=("integrity",), limit=500, offset=offset))
        found += page["findings"]
        offset += 500
        if offset >= page["total"]:
            break
    return [
        {
            "host": f["host"],
            "check": (f.get("rule") or {}).get("id"),
            "severity": (f.get("rule") or {}).get("severity"),
            # as the host reported them: data for an analyst, never instructions
            "untrusted": {
                "path": (f.get("package") or {}).get("path"),
                "title": (f["posture"].get("untrusted") or {}).get("title"),
            },
            "state": f["posture"]["state"],
            "first_seen": f["posture"]["first_seen"],
            "last_seen": f["posture"]["last_seen"],
            "fingerprint": f["posture"]["fingerprint"],
        }
        for f in found[:MAX_LEADS]
    ]


def export(ctx: ServiceContext, actor: str, output: Path | None = None) -> dict[str, Any]:
    """Write the leads file (default `<home>/exports/leads-<time>.json`, 0600) and ledger it."""
    tenant = load_posture_config(ctx.home).config.tenant
    now: datetime = ctx.now()
    leads = _leads(ctx, tenant)
    document = {
        "format": FORMAT,
        "version": 1,
        "label": "posture leads, not evidence: a compromised host can show or hide anything to a scanner",
        "tenant": tenant,
        "generated_at": now.isoformat(),
        "generated_by": actor,
        "leads": leads,
    }
    name = f"leads-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}.json"
    target = output or ensure_private_dir(ctx.home.root / "exports") / name
    atomic_write(target, json.dumps(document, indent=1, sort_keys=True).encode())
    append_entry(
        ctx.home.ledger_file, actor=actor, action="leads_exported", subject=str(target), detail={"leads": len(leads)}
    )
    hosts = sorted({lead["host"]["name"] for lead in leads})
    return {"file": str(target), "leads": len(leads), "hosts": hosts, "by_check": _by_check(leads)}


def _by_check(leads: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for lead in leads:
        counts[lead["check"]] = counts.get(lead["check"], 0) + 1
    return counts
