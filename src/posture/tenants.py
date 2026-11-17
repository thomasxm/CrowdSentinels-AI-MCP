"""Several teams on one controller (plan §14, exercise mode): each team works in its own posture
home, `<home>/tenants/<name>`, chosen with `crowdsentinel posture --tenant NAME` (or
CROWDSENTINEL_POSTURE_TENANT). Each home keeps its own:
- scope and inventory;
- SSH keys and known_hosts;
- approvals, ledger, findings and webhooks;
- systemd units and MCP entry (`...-<name>`);
- Elasticsearch stream and writer role (`<prefix>-findings-<name>`).

posture.yaml in a team's home must name that team. An MCP server serves one team: its client
entry, or `--tenant`, says which.
"""

from __future__ import annotations

from typing import Any

from src.posture.errors import PostureError
from src.posture.home import DEFAULT_TENANT, TENANT_NAME, TENANTS_DIR, PostureHome


def _row(home: PostureHome, name: str) -> dict[str, Any]:
    from src.posture.config.loader import load_posture_config
    from src.posture.findings.store import FindingsStore

    row: dict[str, Any] = {"tenant": name, "home": str(home.root), "problems": []}
    try:
        config = load_posture_config(home).config
        row["configured_tenant"] = config.tenant
    except PostureError as exc:
        row["problems"].append(str(exc))
    row["scope"] = home.scope_file.is_file()
    row["findings_store"] = FindingsStore(home.findings_db).exists()
    return row


def list_tenants(base: PostureHome) -> dict[str, Any]:
    """Read-only: the controller's own home and each team's, with what is wrong with any."""
    rows = [_row(base, DEFAULT_TENANT)]
    directory = base.root / TENANTS_DIR
    if directory.is_dir():
        for entry in sorted(directory.iterdir()):
            if entry.is_dir() and not entry.is_symlink() and TENANT_NAME.fullmatch(entry.name):
                rows.append(_row(PostureHome(entry), entry.name))
    configured = [r.get("configured_tenant") for r in rows]
    for row in rows:
        if row.get("configured_tenant") and configured.count(row["configured_tenant"]) > 1:
            row["problems"].append(f"another home also says tenant {row['configured_tenant']!r}: their findings and "
                                   "Elasticsearch stream would mix")  # fmt: skip
    return {"base": str(base.root), "tenants": rows, "ok": not any(r["problems"] for r in rows)}
