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


def _endpoint(hosts: str) -> tuple[str, int]:
    """host and port of the first Elasticsearch URL: never the URL itself, which may carry a password."""
    first = hosts.split(",")[0].strip()
    url = urlsplit(first if "://" in first else f"http://{first}")
    try:
        port = url.port or (443 if url.scheme == "https" else 9200)
    except ValueError:
        port = 9200
    return url.hostname or "", port


def _reachable(host: str, port: int) -> bool:
    """Whether the host accepts a TCP connection (the IR server needs Elasticsearch to start)."""
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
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
        host, port = _endpoint(hosts)
        if not _reachable(host, port):
            notes.append(
                f"warning: Elasticsearch at {host}:{port} is not reachable now: {IR} will not start "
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
CODEX_TIMEOUT = 60


def _codex(args: list[str], what: str) -> int:
    """Run `codex mcp ...` and return its exit code. Errors name only `what`: the command line
    carries the servers' secrets."""
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=CODEX_TIMEOUT, check=False).returncode
    except subprocess.TimeoutExpired:
        raise ClientError(f"`codex mcp {what}` timed out after {CODEX_TIMEOUT}s") from None
    except OSError as exc:
        raise ClientError(f"`codex mcp {what}` could not run ({exc.strerror})") from None


def _codex_add(exe: str, server: Server) -> str | None:
    """None when added, else why not. `codex mcp add` replaces an entry in place, so a failure
    leaves the previous entry as it was."""
    env_args = [arg for key, value in server.env.items() for arg in ("--env", f"{key}={value}")]
    try:
        code = _codex([exe, "mcp", "add", server.name, *env_args, "--", server.command], f"add {server.name}")
    except ClientError as exc:
        return str(exc)
    return None if code == 0 else f"`codex mcp add {server.name}` failed (exit {code})"


def codex(action: str, wanted: Sequence[Server]) -> str:
    exe = shutil.which("codex")
    if exe is None:
        raise ClientError("codex not found on PATH: install Codex CLI first")
    if action == "remove":
        present = [name for name in NAMES if _codex([exe, "mcp", "get", name], f"get {name}") == 0]
        failed = [name for name in present if _codex([exe, "mcp", "remove", name], f"remove {name}") != 0]
        if failed:
            raise ClientError(f"`codex mcp remove` failed for {', '.join(failed)}")
        return f"removed {', '.join(present)}" if present else "nothing to remove"
    results = {server.name: _codex_add(exe, server) for server in wanted}
    added = [name for name, error in results.items() if error is None]
    errors = [error for error in results.values() if error is not None]
    if errors:
        raise ClientError("; ".join(errors) + (f" (added {', '.join(added)})" if added else ""))
    return f"added {', '.join(added)} (check: codex mcp list)"


# ---------------------------------------------------------------- Continue: edit config.yaml
def _write_private(path: Path, text: str, mode: int) -> None:
    """Replace path atomically, keeping its permissions (the file holds credentials)."""
    temp = path.with_name(f".{path.name}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(temp, mode)
    os.replace(temp, path)


def _load(path: Path, text: str) -> tuple[dict, list]:
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:  # its message quotes the line, which may hold a key
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark is not None else ""
        raise ClientError(f"{path} is not valid YAML{where}; fix it before re-running") from None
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
    path = path.resolve()  # a dotfiles symlink stays a symlink: its target is what gets edited
    original = path.read_text(encoding="utf-8")
    data, current = _load(path, original)
    names = {server.name for server in wanted} if action == "add" else set(NAMES)
    kept = [entry for entry in current if not (isinstance(entry, dict) and entry.get("name") in names)]
    removed = [entry["name"] for entry in current if isinstance(entry, dict) and entry.get("name") in names]
    if action == "add":
        kept += [{"name": s.name, "command": s.command, "env": s.env} for s in wanted]
    updated = {**data, "mcpServers": kept} if kept else {k: v for k, v in data.items() if k != "mcpServers"}
    if action == "remove" and not removed:
        return "nothing to remove"
    if updated == data:
        return "already up to date"
    mode = path.stat().st_mode & 0o777
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.bak-{stamp}")
    _write_private(backup, original, mode)
    _write_private(path, yaml.safe_dump(updated, sort_keys=False), mode)
    note = "; its comments and formatting were not kept" if "#" in original else ""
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
        except (ClientError, OSError) as exc:
            print(f"{client}: {exc}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
