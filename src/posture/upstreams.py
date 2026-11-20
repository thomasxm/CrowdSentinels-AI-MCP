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

Presets so far:
- `osv` (OSV-Scanner `experimental-mcp`): get_vulnerability_details (asks osv.dev about one
  identifier), scan_vulnerable_dependencies (lockfiles under artefacts/ only).
  `ignore_vulnerability` is never offered (advice for writing scanner config, nothing to gate).
- `trivy` (Aqua's Trivy MCP server, running posture's own pinned Trivy): scan_filesystem (a path
  under artefacts/; vulnerabilities, misconfigurations, secrets, licences). Offline: it reads a
  private copy of posture's verified vulnerability database and never updates anything; scan
  and findings are read in one session (the server keeps findings in memory) and only the
  findings are returned (the server's instructions for models are dropped). scan_image and
  scan_repository are never offered (they pull from registries and arbitrary git URLs), nor
  the Aqua Platform mode.
- `cac` (ComplianceAsCode content-mcp, in its own hash-pinned Python environment,
  src/posture/upstream_runtime.py): rule, profile, product and control lookups in the pinned
  content release (what a failed SSG rule checks and how it is fixed, which controls map to
  which rules). Offline, no AI features, no API key. Never offered: rule, template and control
  file generation, policy-document parsing (arbitrary files and URLs), validation of paths,
  requirement updates (repository writes), and the build-artefact tools.
- `fleet` (Fleet's fleet-mcp, built by the operator: Fleet publishes no binary; pinned by its
  SHA-256 in posture.yaml and copied in by setup): hosts, software inventory, policy compliance
  and CVE exposure from the organisation's Fleet, with an API-only observer token read from a
  private file at each call. It reaches only the configured Fleet: every other HTTP request goes
  to a closed local port. Never offered: live queries, saved and vetted queries, the osquery
  schema tools, host user lists (src/posture/upstream_policy.py).
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.regular import SAFE_READ, fdopen_regular
from src.posture.service import ServiceContext
from src.posture.upstream_policy import (  # noqa: F401 - the policies are part of this module's interface
    CAC_TOOLS,
    FLEET_TOOLS,
    UpstreamError,
    check_cac,
    check_fleet,
)

MAX_OUTPUT_CHARS = 256 << 10
CALL_TIMEOUT = 300
_VULN_ID = re.compile(  # CVE and GHSA ids only in their exact forms; other OSV databases: PREFIX-<id>
    r"(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|(?!CVE-|GHSA-)[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._:-]{1,64})"
)


@dataclass(frozen=True)
class Preset:
    tool_id: str  # the tool store binary
    args: tuple[str, ...]  # `{<tool id>}`: the path of a helper binary
    tools: tuple[str, ...]  # what posture can offer from this upstream
    helpers: tuple[str, ...] = ()  # more tool store binaries the upstream runs
    env: tuple[tuple[str, str], ...] = ()  # `{workdir}`, `{scratch}` filled in
    data: str | None = None  # posture's scanner data the upstream reads (a private copy)
    runtime: str | None = None  # a Python environment (src/posture/upstream_runtime.py), not a tool binary
    byo: bool = False  # the operator's binary, pinned by upstreams[].binary_sha256 (no release to download)


BLACKHOLE = "http://127.0.0.1:9"  # the discard port: nothing listens there
NO_NETWORK = (  # no programs on PATH (git, ssh, curl) and every proxy variable at a closed local port
    ("PATH", "{scratch}/no-programs"),
    *(
        (name, BLACKHOLE)
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")
    ),
    ("NO_PROXY", ""),
    ("no_proxy", ""),
    ("GIT_CONFIG_NOSYSTEM", "1"),
)
TRIVY_ENV = (
    ("TRIVY_CACHE_DIR", "{scratch}/cache"),  # per call: concurrent scans never share Trivy's cache
    ("TRIVY_SKIP_DB_UPDATE", "true"),
    ("TRIVY_SKIP_JAVA_DB_UPDATE", "true"),
    ("TRIVY_SKIP_CHECK_UPDATE", "true"),
    ("TRIVY_SKIP_VERSION_CHECK", "true"),
    ("TRIVY_DISABLE_TELEMETRY", "true"),
    ("TRIVY_OFFLINE_SCAN", "true"),
    ("TRIVY_NO_PROGRESS", "true"),
    ("TMPDIR", "{scratch}"),
    # Trivy fetches Terraform remote modules (registry over HTTPS, `git clone`) even with
    # --offline-scan, and has no flag against it: a staged file must not make the controller
    # fetch anything.
    *NO_NETWORK,
)
CAC_ENV = (
    ("CONTENT_AGENT_CONTENT__REPOSITORY", "{content}"),  # the pinned release, never a managed clone
    ("CONTENT_AGENT_CONTENT__AUTO_UPDATE", "false"),
    ("CONTENT_AGENT_AI__ENABLED", "false"),
    ("CONTENT_AGENT_LOGGING__FILE", "{scratch}/server.log"),
    ("CONTENT_AGENT_LOGGING__CONSOLE", "false"),
    ("CONTENT_AGENT_JOBS__DATABASE", "{scratch}/jobs.db"),
    ("CONTENT_AGENT_BUILD__BUILD_DIR", "{scratch}/builds"),
    ("GIT_PYTHON_REFRESH", "quiet"),  # GitPython is imported; with no git on PATH it must not fail
    ("TMPDIR", "{scratch}"),
    *NO_NETWORK,
)
FLEET_ENV = (
    ("FLEET_MCP_SCHEMA_REFRESH_DISABLE", "1"),  # its schema refresh fetches from GitHub
    ("LOG_LEVEL", "warn"),
    ("TMPDIR", "{scratch}"),
    *NO_NETWORK,  # NO_PROXY is then set to the Fleet host alone: every other request hits the closed port
)
PRESETS = {
    "osv": Preset("osv-scanner", ("experimental-mcp",), ("get_vulnerability_details", "scan_vulnerable_dependencies")),
    "trivy": Preset("trivy-mcp", ("--transport", "stdio", "--trivy-binary", "{trivy}"), ("scan_filesystem",),
                    helpers=("trivy",), env=TRIVY_ENV, data="trivy"),
    "cac": Preset("", ("-I", "-B", "-m", "content_agent", "--log-level", "WARNING"), tuple(CAC_TOOLS), env=CAC_ENV,
                  runtime="content-mcp"),
    "fleet": Preset("fleet-mcp", ("-transport", "stdio"), tuple(FLEET_TOOLS), env=FLEET_ENV, byo=True),
}  # fmt: skip
TRIVY_SCANNERS = ("vuln", "misconfig", "secret", "license")
TRIVY_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")  # highest first
FINDINGS_PAGE = 200  # the Trivy MCP server's largest page
MAX_PAGES = 500


def upstream_dir(ctx: ServiceContext, name: str) -> Path:
    return ensure_private_dir(ensure_private_dir(ctx.home.root / "upstreams") / name)


def artefacts_dir(ctx: ServiceContext, name: str) -> Path:
    return ensure_private_dir(upstream_dir(ctx, name) / "artefacts")


def check_vuln_id(value: str) -> str:
    text = str(value).strip()
    if len(text) > 80 or not _VULN_ID.fullmatch(text):
        raise UpstreamError("vuln_id: a CVE, GHSA or OSV identifier (e.g. CVE-2024-3094)")
    return text


def check_scan_filesystem(
    ctx: ServiceContext,
    name: str,
    target: str,
    scanners: list[str] | None,
    severities: list[str] | None,
    fixed_only: bool,
) -> dict[str, Any]:
    """The arguments posture sends to Trivy's scan_filesystem: one path under artefacts/, known
    scanners and severities only, JSON output; nothing else is the caller's to set."""
    chosen = list(dict.fromkeys(scanners or ["vuln"]))
    if not chosen or any(s not in TRIVY_SCANNERS for s in chosen):
        raise UpstreamError(f"scanners: one or more of {', '.join(TRIVY_SCANNERS)}")
    levels = list(dict.fromkeys(str(s).upper() for s in (severities or TRIVY_SEVERITIES)))
    if not levels or any(s not in TRIVY_SEVERITIES for s in levels):
        raise UpstreamError(f"severities: one or more of {', '.join(TRIVY_SEVERITIES)}")
    return {"target": check_paths(ctx, name, [target])[0], "targetType": "filesystem", "scanType": chosen,
            "severities": levels, "outputFormat": "json", "fixedOnly": bool(fixed_only)}  # fmt: skip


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


def _launch(
    ctx: ServiceContext, preset: Preset, workdir: Path, scratch: Path, upstream: Any = None
) -> tuple[str, tuple[str, ...], dict[str, str]]:
    """The command, arguments and extra environment of one upstream run: verified copies of the
    preset's binaries in the call's scratch directory, and its data copied in."""
    if preset.runtime:
        return _runtime_launch(ctx, preset, workdir, scratch)
    if preset.byo:
        return _byo_launch(preset, workdir, scratch, upstream)
    command = _materialize(ctx, preset.tool_id, scratch)
    paths = {}
    for helper in preset.helpers:
        target = scratch / helper
        target.mkdir(mode=0o700)
        paths[helper] = _materialize(ctx, helper, target)
    fill = {"workdir": str(workdir), "scratch": str(scratch), **paths}
    if preset.data == "trivy":
        _trivy_data(ctx, workdir)
        _link_trivy_db(workdir / "cache" / "db", scratch / "cache" / "db")
    return command, tuple(a.format(**fill) for a in preset.args), {k: v.format(**fill) for k, v in preset.env}


def byo_path(workdir: Path, preset: Preset) -> Path:
    """Where setup keeps the operator's binary for this upstream."""
    return workdir / "bin" / preset.tool_id


def copy_verified(source: Path, target: Path, sha256: str) -> str:
    """Copy `source` to `target` (0700) while hashing the same bytes; the copy only if it matches."""
    digest = hashlib.sha256()
    try:
        source_fd = os.open(source, SAFE_READ)
    except OSError as exc:
        raise UpstreamError(
            f"{source.name} is not there ({exc.strerror}): `posture setup` copies it from upstreams[].binary"
        ) from exc
    opened = fdopen_regular(source_fd)
    if opened is None:
        raise UpstreamError(f"{source} is not a regular file")
    with opened[0] as reader:
        _copy_hashing(reader, target, digest)
    os.chmod(target, 0o700)
    if digest.hexdigest() != sha256:
        target.unlink()
        raise UpstreamError(f"{source} does not match upstreams[].binary_sha256 (`posture setup` copies it again)")
    return str(target)


def _copy_hashing(reader: Any, target: Path, digest: Any) -> None:
    with open(target, "xb") as writer:  # noqa: PTH123
        for block in iter(lambda: reader.read(1 << 20), b""):
            digest.update(block)
            writer.write(block)


def _byo_launch(
    preset: Preset, workdir: Path, scratch: Path, upstream: Any
) -> tuple[str, tuple[str, ...], dict[str, str]]:
    if upstream is None or not getattr(upstream, "binary_sha256", None):
        raise UpstreamError(f"{preset.tool_id} needs upstreams[].binary_sha256")
    command = copy_verified(byo_path(workdir, preset), scratch / preset.tool_id, upstream.binary_sha256)
    env = {k: v.format(scratch=str(scratch), workdir=str(workdir)) for k, v in preset.env}
    return command, preset.args, {**env, **_fleet_env(upstream)}


def _fleet_env(upstream: Any) -> dict[str, str]:
    """The Fleet connection: URL, the API-only token (read from its private file now, never logged),
    a throwaway MCP token (fleet-mcp insists on one even over stdio), only the Fleet host unproxied."""
    import secrets
    from urllib.parse import urlsplit

    host = str(urlsplit(upstream.fleet_url).hostname or "")
    env = {"FLEET_BASE_URL": upstream.fleet_url, "FLEET_API_KEY": _secret(Path(upstream.fleet_api_key_file)),
           "MCP_AUTH_TOKEN": secrets.token_hex(32), "NO_PROXY": host, "no_proxy": host}  # fmt: skip
    if upstream.fleet_ca_file:
        env["FLEET_CA_FILE"] = upstream.fleet_ca_file
    return env


def _secret(path: Path) -> str:
    """A token file posture's user owns and nobody else can read, in a folder only it can change;
    read through one descriptor (no link followed, never blocking, bounded); never in a message."""
    try:
        parent = path.parent.stat()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise UpstreamError(f"{path} cannot be read ({exc.strerror})") from exc
    try:
        info = os.fstat(fd)
        private = info.st_uid == os.geteuid() and not info.st_mode & 0o077 and parent.st_uid in (0, os.geteuid())
        if not stat.S_ISREG(info.st_mode) or not private or parent.st_mode & 0o022 or info.st_size > 4096:
            raise UpstreamError(f"{path} must be a small regular file owned by posture's user, mode 0600 or 0400, "
                                "in a folder no one else can write")  # fmt: skip
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    token = raw.decode("utf-8", "replace").strip()
    if not token or not token.isprintable() or " " in token:
        raise UpstreamError(f"{path} does not hold a token")
    return token


def _runtime_launch(
    ctx: ServiceContext, preset: Preset, workdir: Path, scratch: Path
) -> tuple[str, tuple[str, ...], dict[str, str]]:
    """An upstream in its own Python environment: checked file by file against its manifest first."""
    from src.posture import upstream_runtime
    from src.posture.service import content_store

    runtime = upstream_runtime.RUNTIMES[str(preset.runtime)]
    root = workdir / "runtime"
    problem = upstream_runtime.problem(root, runtime, content_store(ctx))
    if problem:
        raise UpstreamError(f"the upstream's environment: {problem}")
    fill = {
        "scratch": str(scratch),
        "runtime": str(root),
        "content": str(upstream_runtime.data_dir(root, runtime.data[0])),
    }
    command = str(root / "venv" / "bin" / "python")
    return command, tuple(a.format(**fill) for a in preset.args), {k: v.format(**fill) for k, v in preset.env}


def _trivy_data(ctx: ServiceContext, workdir: Path) -> None:
    """A private copy of posture's verified Trivy database for the upstream (it must not write to
    posture's own); copied again only when posture's changes."""
    import shutil

    from src.posture.data.vulndb import tool_env

    source = Path(tool_env(ctx.home, "trivy")["TRIVY_CACHE_DIR"]) / "db"
    if not (source / "trivy.db").is_file() or not (source / "metadata.json").is_file():
        raise UpstreamError("posture has no Trivy database yet (`posture data refresh`)")
    cache = ensure_private_dir(workdir / "cache")
    target = ensure_private_dir(cache / "db")
    lock = os.open(cache / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)  # one copy at a time; concurrent calls wait for it
        if _same_copy(source, target):
            return
        for name in ("trivy.db", "metadata.json"):  # metadata last: a torn copy is copied again
            temporary = target / f".{name}.tmp"
            shutil.copy2(source / name, temporary)  # keeps the time: a later write to the copy shows
            os.chmod(temporary, 0o400)  # read-only: a call's Trivy (linked to it) cannot change it
            os.replace(temporary, target / name)
    finally:
        os.close(lock)


def _same_copy(source: Path, target: Path) -> bool:
    """The private copy is posture's database as copied: same metadata, and the database file's size
    and modification time unchanged since (a write through a call's link would change them)."""
    try:
        if (target / "metadata.json").read_bytes() != (source / "metadata.json").read_bytes():
            return False
        a, b = (source / "trivy.db").stat(), (target / "trivy.db").stat()
    except OSError:
        return False
    return (a.st_size, a.st_mtime_ns) == (b.st_size, b.st_mtime_ns)


def _link_trivy_db(private: Path, per_call: Path) -> None:
    """The call's own Trivy cache, its database linked from the private copy (no second copy)."""
    per_call.mkdir(parents=True, mode=0o700)
    for name in ("trivy.db", "metadata.json"):
        os.link(private / name, per_call / name)


def _materialize(ctx: ServiceContext, tool_id: str, destination: Path) -> str:
    """A verified copy of the upstream's binary to run (the tool store's rule: never the slot)."""
    if not _installed(ctx, tool_id):
        raise UpstreamError(f"{tool_id} is not installed in posture's tool store (`posture tools install {tool_id}`)")
    return str(_store(ctx).materialize(tool_id, destination))


def _text(result: Any) -> str:
    return "\n".join(getattr(part, "text", "") for part in result)


async def _call(
    command: str, args: tuple[str, ...], cwd: Path, tool: str, arguments: dict[str, Any], extra: dict[str, str]
) -> str:
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "LANG": "C.UTF-8", **extra}  # nothing from posture's own
    transport = StdioTransport(command=command, args=list(args), env=env, cwd=str(cwd))
    async with Client(transport) as client:
        text = _text(await client.call_tool(tool, arguments))
        if tool == "scan_filesystem":
            return await _trivy_findings(client, text, arguments)
    return text


async def _trivy_findings(client: Any, scanned: str, arguments: dict[str, Any]) -> str:
    """The scan's findings, read in the same session (the server keeps them in memory), without
    the server's notes for models: batch, counts and findings only."""
    scan = json.loads(scanned)
    batch = str(scan["batch_id"])
    lowest = [s for s in TRIVY_SEVERITIES if s in arguments["severities"]][-1]
    request = {"batchID": batch, "minSeverity": lowest, "categories": arguments["scanType"], "limit": FINDINGS_PAGE}
    found, used, token, complete = [], 0, "", False
    budget = MAX_OUTPUT_CHARS - 4096  # the reply stays whole JSON under the output cap
    for _page in range(MAX_PAGES):
        arguments_page = {**request, **({"token": token} if token else {})}
        page = json.loads(_text(await client.call_tool("findings_list", arguments_page)))
        for item in page.get("findings") or []:
            if arguments.get("fixedOnly") and isinstance(item, dict) and item.get("c") == 0 and not item.get("fv"):
                continue  # the server ignores fixedOnly: vulnerabilities without a fixed version are dropped here
            size = len(json.dumps(item, sort_keys=True)) + 2
            if used + size > budget:
                break
            found.append(item)
            used += size
        else:
            token = str(page.get("next_token") or "")
            if not token:
                complete = True
                break
            continue
        break
    reply = {"batch_id": batch, "counts": scan.get("counts") or {}, "findings": found, "complete": complete}
    return json.dumps(reply, sort_keys=True)


def call(ctx: ServiceContext, name: str, tool: str, arguments: dict[str, Any], actor: str) -> dict[str, Any]:
    """Synchronous `acall` (CLI, tests)."""
    return asyncio.run(acall(ctx, name, tool, arguments, actor))


async def acall(ctx: ServiceContext, name: str, tool: str, arguments: dict[str, Any], actor: str) -> dict[str, Any]:
    """Call an allowlisted upstream tool with already-checked arguments; audited."""
    from fastmcp.exceptions import ToolError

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
            command, args, extra = _launch(ctx, preset, workdir, Path(scratch), upstream)
            text = await asyncio.wait_for(_call(command, args, workdir, tool, arguments, extra), CALL_TIMEOUT)
    except UpstreamError:
        outcome = "refused"
        raise
    except ToolError as exc:  # the tool answered with an error: its message is upstream data, shown cleaned
        outcome = "upstream error"
        said = " ".join("".join(c if c.isprintable() else " " for c in str(exc)).split())[:300]
        raise UpstreamError(f"{name}.{tool}: the upstream answered with an error (untrusted): {said}") from exc
    except Exception as exc:  # the upstream's own failure: reported, never its internals
        outcome = f"failed: {type(exc).__name__}"
        raise UpstreamError(f"{name}.{tool} failed ({type(exc).__name__})") from exc
    finally:
        detail = {"upstream": name, "tool": tool, "arguments_sha256": digest, "outcome": outcome,
                  "seconds": round(time.monotonic() - started, 2)}  # fmt: skip
        append_entry(ctx.home.ledger_file, actor=actor, action="upstream_call", subject=f"{name}.{tool}", detail=detail)
    truncated = len(text) > MAX_OUTPUT_CHARS
    return {"upstream": name, "tool": tool, "untrusted": text[:MAX_OUTPUT_CHARS], "truncated": truncated}


def _ready(ctx: ServiceContext, upstream: Any, preset: Preset) -> bool:
    name = upstream.name
    if preset.byo:
        path = byo_path(upstream_dir(ctx, name), preset)
        return path.is_file() and not path.is_symlink() and _file_sha256(path) == upstream.binary_sha256
    if not preset.runtime:
        return all(_installed(ctx, tool_id) for tool_id in (preset.tool_id, *preset.helpers))
    from src.posture import upstream_runtime
    from src.posture.service import content_store

    root = upstream_dir(ctx, name) / "runtime"
    return upstream_runtime.problem(root, upstream_runtime.RUNTIMES[preset.runtime], content_store(ctx)) is None


def status(ctx: ServiceContext) -> list[dict[str, Any]]:
    """For doctor: each configured upstream, its mode and what it offers."""
    from src.posture.config.loader import load_posture_config

    rows = []
    for upstream in load_posture_config(ctx.home).config.upstreams:
        preset = PRESETS[upstream.preset]
        ready = _ready(ctx, upstream, preset)
        rows.append({"name": upstream.name, "preset": upstream.preset, "ready": ready, "mode": "read-only",
                     "allowed": list(upstream.allow), "not_offered": [t for t in preset.tools if t not in upstream.allow]})  # fmt: skip
    return rows


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:  # noqa: PTH123
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()
