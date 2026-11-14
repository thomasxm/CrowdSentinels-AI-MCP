"""What prioritisation needs to know about a host, as of its last scan (plan §9.1).

`state/host-attributes.json`: host id -> asset class, publicly exposed (None = not stated) and
SSVC mission impact (None = not stated), from the inventory when the host was last scanned. A
change in the inventory (a host taken off the internet, say) takes effect at its next scan.
"""

from __future__ import annotations

import fcntl
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from src.posture.home import PostureHome, ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.setup.files import atomic_write

FILE = "host-attributes.json"
MAX_BYTES = 64 << 20


@dataclass(frozen=True)
class HostAttributes:
    asset_class: str
    publicly_exposed: bool | None
    mission_impact: str | None
    updated_at: str


def _path(home: PostureHome) -> Any:
    return home.state_dir / FILE


def load(home: PostureHome) -> dict[str, HostAttributes]:
    path = _path(home)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    try:
        data = json.loads(raw) if len(raw) <= MAX_BYTES else {}
    except ValueError:
        return {}  # damaged: treated as "nothing stated"; the next scan rewrites it
    found = {}
    for host_id, entry in data.items() if isinstance(data, dict) else ():
        if not isinstance(entry, dict):
            continue
        exposed = entry.get("publicly_exposed")
        impact = entry.get("mission_impact")
        found[str(host_id)] = HostAttributes(
            asset_class=str(entry.get("asset_class") or "unknown"),
            publicly_exposed=exposed if isinstance(exposed, bool) else None,
            mission_impact=impact if impact in {"low", "medium", "high"} else None,
            updated_at=str(entry.get("updated_at") or ""),
        )
    return found


def record(home: PostureHome, hosts: Iterable[Host], now: datetime) -> None:
    """Merge the hosts' current attributes in (under a lock; other hosts are kept)."""
    hosts = list(hosts)
    if not hosts:
        return
    state = ensure_private_dir(home.state_dir)
    lock = os.open(state / f".{FILE}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = {k: v.__dict__ for k, v in load(home).items()}
        for host in hosts:
            current[host.host_id.lower()] = {
                "asset_class": host.asset_class,
                "publicly_exposed": host.publicly_exposed,
                "mission_impact": host.mission_impact,
                "updated_at": now.isoformat(),
            }
        atomic_write(_path(home), json.dumps(current, sort_keys=True, indent=1).encode())
    finally:
        os.close(lock)
