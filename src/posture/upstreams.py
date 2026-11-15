"""Upstream MCP servers behind posture's policy gateway.

Posture re-registers only the upstream tools posture.yaml `upstreams[].allow` lists (default:
none), each as a posture tool `<upstream>_<tool>` with posture's own argument policy, and calls
the upstream through a short-lived MCP client:

1. Launch control: stdio upstreams from a preset only (no command line from configuration or a
   client), the binary from posture's hash-verified tool store, a minimal environment, the
   working directory `<home>/upstreams/<name>/`.
2. Argument policy: per tool (identifier forms, paths that must resolve inside the upstream's
   `artefacts/` directory, size limits); a refusal never reaches the upstream.
3. Output policy: text only, capped, returned under `untrusted` (upstream data).
4. Audit: every call posture forwards, and every call to a tool the allowlist does not name, is
   in the ledger (upstream, tool, SHA-256 of the arguments, caller, outcome, duration);
   arguments themselves are not logged. Arguments the policy refuses never leave the MCP tool
   (the caller gets the refusal).

Presets so far: `osv` (OSV-Scanner `experimental-mcp`): get_vulnerability_details (asks osv.dev
about one identifier), scan_vulnerable_dependencies (lockfiles under artefacts/ only).
`ignore_vulnerability` is never offered (advice for writing scanner config, nothing to gate).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.service import ServiceContext

MAX_OUTPUT_CHARS = 256 << 10
CALL_TIMEOUT = 300
_VULN_ID = re.compile(  # CVE and GHSA ids only in their exact forms; other OSV databases: PREFIX-<id>
    r"(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|(?!CVE-|GHSA-)[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._:-]{1,64})"
)


class UpstreamError(PostureError):
    """An upstream call was refused by policy or failed."""


@dataclass(frozen=True)
class Preset:
    tool_id: str  # the tool store binary
    args: tuple[str, ...]
    tools: tuple[str, ...]  # what posture can offer from this upstream


PRESETS = {
    "osv": Preset("osv-scanner", ("experimental-mcp",), ("get_vulnerability_details", "scan_vulnerable_dependencies"))
}


def upstream_dir(ctx: ServiceContext, name: str) -> Path:
    return ensure_private_dir(ensure_private_dir(ctx.home.root / "upstreams") / name)


def artefacts_dir(ctx: ServiceContext, name: str) -> Path:
    return ensure_private_dir(upstream_dir(ctx, name) / "artefacts")


def check_vuln_id(value: str) -> str:
    text = str(value).strip()
    if len(text) > 80 or not _VULN_ID.fullmatch(text):
        raise UpstreamError("vuln_id: a CVE, GHSA or OSV identifier (e.g. CVE-2024-3094)")
    return text


def check_paths(ctx: ServiceContext, name: str, paths: list[str]) -> list[str]:
    """Every path must resolve (symlinks followed) inside the upstream's artefacts directory."""
    if not paths or len(paths) > 20:
        raise UpstreamError("paths: 1 to 20 paths under the upstream's artefacts directory")
    root = artefacts_dir(ctx, name).resolve()
    checked = []
    for raw in paths:
        path = (root / str(raw)).resolve() if not os.path.isabs(str(raw)) else Path(str(raw)).resolve()
        if path != root and root not in path.parents:
            raise UpstreamError(f"paths: {raw!r} is outside {root} (put what to scan there)")
        checked.append(str(path))
    return checked


def _store(ctx: ServiceContext) -> Any:
    from src.posture.config.loader import load_posture_config
    from src.posture.service import active_lock
    from src.posture.toolstore.store import ToolStore

    return ToolStore(ctx.home, active_lock(ctx), load_posture_config(ctx.home).config.tool_store)


def _installed(ctx: ServiceContext, tool_id: str) -> bool:
    return _store(ctx).binary(tool_id) is not None


def _materialize(ctx: ServiceContext, tool_id: str, destination: Path) -> str:
    """A verified copy of the upstream's binary to run (the tool store's rule: never the slot)."""
    if not _installed(ctx, tool_id):
        raise UpstreamError(f"{tool_id} is not installed in posture's tool store (`posture tools install {tool_id}`)")
    return str(_store(ctx).materialize(tool_id, destination))


async def _call(command: str, args: tuple[str, ...], cwd: Path, tool: str, arguments: dict[str, Any]) -> str:
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "LANG": "C.UTF-8"}  # nothing from posture's own environment
    transport = StdioTransport(command=command, args=list(args), env=env, cwd=str(cwd))
    async with Client(transport) as client:
        result = await client.call_tool(tool, arguments)
    return "\n".join(getattr(part, "text", "") for part in result)


def call(ctx: ServiceContext, name: str, tool: str, arguments: dict[str, Any], actor: str) -> dict[str, Any]:
    """Synchronous `acall` (CLI, tests)."""
    return asyncio.run(acall(ctx, name, tool, arguments, actor))


async def acall(ctx: ServiceContext, name: str, tool: str, arguments: dict[str, Any], actor: str) -> dict[str, Any]:
    """Call an allowlisted upstream tool with already-checked arguments; audited."""
    from src.posture.config.loader import load_posture_config

    upstream = next((u for u in load_posture_config(ctx.home).config.upstreams if u.name == name), None)
    digest = hashlib.sha256(json.dumps(arguments, sort_keys=True, default=str).encode()).hexdigest()
    if upstream is None or tool not in upstream.allow:  # recorded too: every call is in the ledger
        detail = {"upstream": name, "tool": tool, "arguments_sha256": digest, "outcome": "refused: not allowed",
                  "seconds": 0.0}  # fmt: skip
        append_entry(ctx.home.ledger_file, actor=actor, action="upstream_call", subject=f"{name}.{tool}", detail=detail)
        raise UpstreamError(f"{name}.{tool} is not allowed by posture.yaml upstreams")
    preset = PRESETS[upstream.preset]
    started, outcome = time.monotonic(), "ok"
    try:
        workdir = upstream_dir(ctx, name)
        with tempfile.TemporaryDirectory(prefix="bin-", dir=workdir) as scratch:
            command = _materialize(ctx, preset.tool_id, Path(scratch))
            text = await asyncio.wait_for(_call(command, preset.args, workdir, tool, arguments), CALL_TIMEOUT)
    except UpstreamError:
        outcome = "refused"
        raise
    except Exception as exc:  # the upstream's own failure: reported, never its internals
        outcome = f"failed: {type(exc).__name__}"
        raise UpstreamError(f"{name}.{tool} failed ({type(exc).__name__})") from exc
    finally:
        detail = {"upstream": name, "tool": tool, "arguments_sha256": digest, "outcome": outcome,
                  "seconds": round(time.monotonic() - started, 2)}  # fmt: skip
        append_entry(ctx.home.ledger_file, actor=actor, action="upstream_call", subject=f"{name}.{tool}", detail=detail)
    truncated = len(text) > MAX_OUTPUT_CHARS
    return {"upstream": name, "tool": tool, "untrusted": text[:MAX_OUTPUT_CHARS], "truncated": truncated}


def status(ctx: ServiceContext) -> list[dict[str, Any]]:
    """For doctor: each configured upstream, its mode and what it offers."""
    from src.posture.config.loader import load_posture_config

    rows = []
    for upstream in load_posture_config(ctx.home).config.upstreams:
        preset = PRESETS[upstream.preset]
        ready = _installed(ctx, preset.tool_id)
        rows.append({"name": upstream.name, "preset": upstream.preset, "ready": ready, "mode": "read-only",
                     "allowed": list(upstream.allow), "not_offered": [t for t in preset.tools if t not in upstream.allow]})  # fmt: skip
    return rows
