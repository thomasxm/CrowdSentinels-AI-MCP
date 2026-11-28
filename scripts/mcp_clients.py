"""Add or remove the CrowdSentinel (IR) and Posture MCP servers in Codex CLI and Continue CLI.

Run it through scripts/mcp-clients.sh, which uses the checkout's Python environment:

    ./scripts/mcp-clients.sh add    codex|continue|both
    ./scripts/mcp-clients.sh remove codex|continue|both

Codex is changed only through its own `codex mcp add` / `codex mcp remove`. Continue has no such
command, so ~/.continue/config.yaml is edited: a timestamped backup is kept first, and only the
two entries named here are added or removed; the rest of the file stays as it was.

The IR server is added only when ELASTICSEARCH_HOSTS is set, with the same environment variables
the server reads (and setup.sh gives Claude Code). Their values are stored in the client's config
in plain text, as `claude mcp add -e` does; they are never printed.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

CHECKOUT = Path(__file__).resolve().parent.parent
VENV_BIN = CHECKOUT / ".venv" / "bin"
IR, POSTURE = "crowdsentinel", "crowdsentinel-posture"
NAMES = (IR, POSTURE)
IR_ENV = (
    "ELASTICSEARCH_HOSTS",
    "ELASTICSEARCH_API_KEY",
    "ELASTICSEARCH_USERNAME",
    "ELASTICSEARCH_PASSWORD",
    "VERIFY_CERTS",
    "DISABLE_HIGH_RISK_OPERATIONS",
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "THREATFOX_API_KEY",
)
POSTURE_ENV = ("CROWDSENTINEL_POSTURE_HOME", "CROWDSENTINEL_POSTURE_TENANT")
CLIENTS = {"codex": ("codex",), "continue": ("continue",), "both": ("codex", "continue")}
USAGE = "usage: mcp-clients.sh add|remove codex|continue|both"


class ClientError(Exception):
    """A client could not be changed; the message says why and what to do."""


@dataclass(frozen=True)
class Server:
    name: str
    command: str
    env: dict[str, str]


def _reachable(hosts: str) -> bool:
    """Whether the first Elasticsearch host accepts a TCP connection (the IR server needs it to start)."""
    first = hosts.split(",")[0].strip()
    url = urlsplit(first if "://" in first else f"http://{first}")
    try:
        port = url.port or (443 if url.scheme == "https" else 9200)
        with socket.create_connection((url.hostname or "", port), timeout=3):
            return True
    except (OSError, ValueError):
        return False


def servers(environ: Mapping[str, str]) -> tuple[list[Server], list[str]]:
    """The servers to add, and lines to tell the user (why one was skipped, or will not start yet)."""
    found: list[Server] = []
    notes: list[str] = []
    ir_bin = VENV_BIN / "crowdsentinel-mcp-server"
    hosts = environ.get("ELASTICSEARCH_HOSTS", "")
    if not hosts:
        notes.append(f"skipped {IR}: ELASTICSEARCH_HOSTS is not set (export it and ELASTICSEARCH_API_KEY, then re-run)")
    elif not ir_bin.exists():
        notes.append(f"skipped {IR}: {ir_bin} not found (run ./setup.sh)")
    else:
        found.append(Server(IR, str(ir_bin), {key: environ[key] for key in IR_ENV if environ.get(key)}))
        if not _reachable(hosts):
            notes.append(
                f"warning: Elasticsearch at {hosts.split(',')[0].strip()} is not reachable now: {IR} will not start "
                "until it is, and `cn -p` stops while any MCP server fails"
            )
    posture_bin = VENV_BIN / "crowdsentinel-posture-mcp-server"
    if not posture_bin.exists():
        notes.append(f"skipped {POSTURE}: {posture_bin} not found (run ./setup.sh --only posture)")
    else:
        env = {key: environ[key] for key in POSTURE_ENV if environ.get(key)}
        default_home = Path.home() / ".crowdsentinel" / "posture"
        env["CROWDSENTINEL_POSTURE_HOME"] = str(Path(env.get("CROWDSENTINEL_POSTURE_HOME", default_home)).expanduser())
        found.append(Server(POSTURE, str(posture_bin), dict(sorted(env.items()))))
    return found, notes


# ---------------------------------------------------------------- Codex: its own CLI does the edit
def _codex(args: list[str], what: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    if result.returncode != 0 and what:
        raise ClientError(f"`codex mcp {what}` failed (exit {result.returncode})")
    return result


def codex(action: str, wanted: Sequence[Server]) -> str:
    exe = shutil.which("codex")
    if exe is None:
        raise ClientError("codex not found on PATH: install Codex CLI first")
    targets = [server.name for server in wanted] if action == "add" else list(NAMES)
    present = [name for name in targets if _codex([exe, "mcp", "get", name], "").returncode == 0]
    for name in present:  # re-adding replaces an entry with the current settings
        _codex([exe, "mcp", "remove", name], f"remove {name}")
    if action == "remove":
        return f"removed {', '.join(present)}" if present else "nothing to remove"
    for server in wanted:
        env_args = [arg for key, value in server.env.items() for arg in ("--env", f"{key}={value}")]
        _codex([exe, "mcp", "add", server.name, *env_args, "--", server.command], f"add {server.name}")
    return f"added {', '.join(targets)} (check: codex mcp list)"


# ---------------------------------------------------------------- Continue: edit config.yaml
def _write_private(path: Path, text: str, mode: int) -> None:
    """Replace path atomically, keeping its permissions (the file holds credentials)."""
    temp = path.with_name(f".{path.name}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(temp, mode)
    os.replace(temp, path)


def _load(path: Path) -> tuple[dict, list]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ClientError(f"{path} is not a YAML mapping; fix it before re-running")
    current = data.get("mcpServers") or []
    if not isinstance(current, list):
        raise ClientError(f"{path}: mcpServers is not a list; fix it before re-running")
    return data, current


def continue_config(action: str, wanted: Sequence[Server]) -> str:
    path = Path.home() / ".continue" / "config.yaml"
    if not path.exists():
        raise ClientError(f"{path} not found: run `cn` once to create it, then re-run")
    data, current = _load(path)
    names = {server.name for server in wanted} if action == "add" else set(NAMES)
    kept = [entry for entry in current if not (isinstance(entry, dict) and entry.get("name") in names)]
    removed = [entry["name"] for entry in current if isinstance(entry, dict) and entry.get("name") in names]
    if action == "add":
        kept += [{"name": s.name, "command": s.command, "env": s.env} for s in wanted]
    updated = {**data, "mcpServers": kept} if kept else {k: v for k, v in data.items() if k != "mcpServers"}
    if updated == data:
        return "already up to date" if action == "add" else "nothing to remove"
    original = path.read_text(encoding="utf-8")
    mode = path.stat().st_mode & 0o777
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.bak-{stamp}")
    _write_private(backup, original, mode)
    _write_private(path, yaml.safe_dump(updated, sort_keys=False), mode)
    comments = any(line.lstrip().startswith("#") for line in original.splitlines())
    note = "; its comments were not kept" if comments else ""
    done = f"added {', '.join(s.name for s in wanted)}" if action == "add" else f"removed {', '.join(removed)}"
    return f"{done} in {path} (backup: {backup}{note})"


def main(argv: Sequence[str]) -> int:
    if len(argv) != 2 or argv[0] not in ("add", "remove") or argv[1] not in CLIENTS:
        print(USAGE, file=sys.stderr)
        return 2
    action, which = argv
    wanted, notes = servers(os.environ) if action == "add" else ([], [])
    for note in notes:
        print(note)
    if action == "add" and not wanted:
        print("nothing to add", file=sys.stderr)
        return 1
    status = 0
    for client in CLIENTS[which]:
        change = codex if client == "codex" else continue_config
        try:
            print(f"{client}: {change(action, wanted)}")
        except (ClientError, OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
            print(f"{client}: {exc}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
