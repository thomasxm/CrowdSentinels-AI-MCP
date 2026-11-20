"""The posture activity index: one Elasticsearch document per finished run or network
scan, built from the ledger, so incident responders can tell posture's own work from an
attacker's.

Each document says:
- when posture started and finished (`event.start`, `event.end`);
- which hosts it worked on (`related.hosts`), or which addresses a network scan probed
  (`related.ip`);
- from which controller (`observer.hostname`, `observer.ip`);
- the playbook, identity and outcome.

The IR server's `posture_activity_check` tool (CLI: `crowdsentinel handoff activity`) asks whether
posture was on a host at a given time.

Documents go to `<prefix>-activity-<tenant>`, a data stream: append-only, so a window is sent
once, when it finishes. A cursor in the ledger (`<state>/activity-sync.json`) makes each sync send
only new windows. Re-sending is harmless: the document id is its content hash, and Elasticsearch
answers "already there".
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

from src.posture.ledger import read_entries
from src.posture.setup.files import atomic_write

PAIRS = {"run_started": ("run_finished", "run"), "network_scan_started": ("network_scan_finished", "network_scan"),
         "nuclei_scan_started": ("nuclei_scan_finished", "nuclei_scan"),
         "network_discovery_started": ("network_discovery_finished", "network_discovery")}  # fmt: skip
FINISHES = {finish: (start, kind) for start, (finish, kind) in PAIRS.items()}
CHUNK = 500
MAX_ATTEMPTS = 5  # syncs a refused window is retried before it is skipped (and counted)
MAX_RELATED = 1000


def activity_stream(config: Any, tenant: str) -> str:
    return f"{config.index_prefix}-activity-{tenant}"


def _controller() -> tuple[str, list[str]]:
    """This controller's name and non-loopback addresses: what targets saw posture connect from."""
    import ipaddress
    import shutil
    import subprocess

    addresses: set[str] = set()
    tool = shutil.which("ip")
    if tool:
        try:
            done = subprocess.run([tool, "-j", "addr", "show"], capture_output=True, text=True, timeout=10, check=False)  # noqa: S603
            for link in json.loads(done.stdout or "[]"):
                addresses.update(a.get("local", "") for a in link.get("addr_info", []))
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    if not addresses:
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None)}
        except OSError:
            addresses = set()
    kept = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_link_local):
            kept.append(str(ip))
    return socket.gethostname(), sorted(kept)


def window(
    start: dict[str, Any], finish: dict[str, Any], kind: str, tenant: str, observer: tuple[str, list[str]]
) -> dict[str, Any]:
    started, finished = start.get("detail") or {}, finish.get("detail") or {}
    status = str(finished.get("status") or "unknown")
    outcome = "success" if status in {"successful", "ok"} else "failure" if status in {"failed", "error"} else "unknown"
    document: dict[str, Any] = {
        "@timestamp": start["ts"],
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "crowdsentinel.posture.activity",
                  "action": f"posture-{kind}", "start": start["ts"], "end": finish["ts"], "outcome": outcome},
        "observer": {"hostname": observer[0], "ip": observer[1], "product": "CrowdSentinel posture"},
        "user": {"name": start.get("actor")},
        "labels": {"tenant": tenant},
        "posture": {"activity": {"id": start.get("subject"), "kind": kind, "status": status,
                                 "playbook": started.get("playbook"), "identity": started.get("identity"),
                                 "executor": started.get("executor"), "ledger_sha256": finish.get("sha256")}},
    }  # fmt: skip
    hosts = [str(h).lower() for h in _strings(started.get("hosts"))][:MAX_RELATED]
    targets = [str(t) for t in _strings(started.get("targets"))][:MAX_RELATED]  # network scans: addresses probed
    related = {k: v for k, v in (("hosts", hosts), ("ip", targets)) if v}
    if related:
        document["related"] = related
    return document


def _strings(value: Any) -> list[str]:
    """A ledger detail list of names, or nothing when it is not one."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def windows(entries: tuple[dict[str, Any], ...], since: int, tenant: str) -> list[dict[str, Any]]:
    """The windows whose finish entry is at index `since` or later."""
    starts: dict[tuple[str, str], dict[str, Any]] = {}
    found, observer = [], _controller()
    for index, entry in enumerate(entries):
        action = entry.get("action")
        if action in PAIRS:
            starts[(action, str(entry.get("subject")))] = entry
        elif action in FINISHES and index >= since:
            start_action, kind = FINISHES[action]
            start = starts.get((start_action, str(entry.get("subject"))))
            if start is not None:
                found.append(window(start, entry, kind, tenant, observer))
    return found


def _cursor_path(home: Any) -> Path:
    return home.state_dir / "activity-sync.json"


def sync_activity(home: Any, config: Any, tenant: str) -> dict[str, Any]:
    """Send the windows finished since the last sync; {status, stream, sent, errors}."""
    from src.posture.store.client import EsClient, read_api_key
    from src.posture.store.sync import _bulk, document_id

    entries = read_entries(home.ledger_file)
    path = _cursor_path(home)
    try:
        cursor = json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        cursor = {"index": 0, "sha256": None}
    index = int(cursor.get("index", 0))
    if index > len(entries) or (index and entries[index - 1].get("sha256") != cursor.get("sha256")):
        index = 0  # the ledger is not the one synced: send everything again (duplicates are refused)
    pending = windows(entries, index, tenant)
    stream = activity_stream(config, tenant)
    client = EsClient.from_config(config, read_api_key(config.api_key_file or ""))
    sent, errors = 0, []
    for start in range(0, len(pending), CHUNK):
        batch = [(document_id(d), document_id(d), d) for d in pending[start : start + CHUNK]]
        done, failed = _bulk(client, stream, batch)
        sent += len(done)
        errors += failed
    attempts = int(cursor.get("attempts", 0)) + 1 if errors else 0
    skipped = 0
    if errors and attempts >= MAX_ATTEMPTS:  # refused that often: not passing, so move past it, counted
        skipped, attempts = len(pending) - sent, 0
    if not errors or skipped:
        state = {"index": len(entries), "sha256": entries[-1]["sha256"] if entries else None, "attempts": 0,
                 "skipped": int(cursor.get("skipped", 0)) + skipped}  # fmt: skip
    else:
        state = {**cursor, "attempts": attempts}
    atomic_write(path, json.dumps(state).encode())
    status = "synced" if not errors else ("partial" if sent else "failed")
    return {"status": status, "stream": stream, "sent": sent, "pending": len(pending), "errors": errors[:5],
            "skipped": skipped}  # fmt: skip
