"""Connecting CrowdSentinel to a Velociraptor server, usually a remote IR host.

CrowdSentinel needs only the server's API client config (api_client.yaml, made on the server with
`velociraptor config api_client`). `connect` checks it with one real API call (the enrolled
clients), stores a private copy at ~/.crowdsentinel/velociraptor/api_client.yaml
(CROWDSENTINEL_VR_CONFIG_FILE overrides the path; folder 700, file 600) and `load_stored_config`
puts that path in VELOCIRAPTOR_API_CONFIG at server and CLI start, unless the environment already
names one. So no MCP registration has to carry the variable.

2026-12-06: setup installed the Velociraptor package but never connected it to a server, so the 28
Velociraptor tools never registered after setup. A config the server rejects is not stored; one
whose server cannot be reached is stored, with how to reach it (its API listens on 127.0.0.1 by
default: a tunnel, or a reachable bind address; docs/VELOCIRAPTOR.md).
"""

from __future__ import annotations

import asyncio
import os
import re
import tempfile
from pathlib import Path
from typing import Any

# No module-level yaml: PyYAML comes only with the [velociraptor] (and [posture]) extras, and the CLI
# and server import this module at every start (a base install would die on "No module named 'yaml'",
# as 0.7.1 did for posture).

ENV = "VELOCIRAPTOR_API_CONFIG"
REQUIRED_KEYS = ("api_connection_string", "ca_certificate", "client_cert", "client_private_key")
CHECK_SECONDS = 20.0
LIST_CLIENTS_VQL = "SELECT client_id, os_info.hostname AS hostname FROM clients() LIMIT 20"
_LOOPBACK = re.compile(r"^(127\.\d+\.\d+\.\d+|localhost|\[::1\]|::1)(:\d+)?$", re.IGNORECASE)
_MAX_CONFIG_BYTES = 1 << 20
_EXTRA = "pip install 'crowdsentinel-mcp-server[velociraptor]'"


def stored_path() -> Path:
    override = os.environ.get("CROWDSENTINEL_VR_CONFIG_FILE")
    return (
        Path(override).expanduser() if override else Path.home() / ".crowdsentinel" / "velociraptor" / "api_client.yaml"
    )


def load_stored_config() -> str | None:
    """VELOCIRAPTOR_API_CONFIG for this process: kept when set, else the stored copy when there is
    one. Returns the path in use, or None."""
    current = os.environ.get(ENV, "").strip()
    if current:
        return current
    path = stored_path()
    if path.is_file():
        os.environ[ENV] = str(path)
        return str(path)
    return None


def status() -> dict[str, Any]:
    """Whether a Velociraptor server is configured, and which config is used (no network call)."""
    env = os.environ.get(ENV, "").strip()
    path = env or (str(stored_path()) if stored_path().is_file() else None)
    if not path:
        return {"configured": False, "how": "crowdsentinel velociraptor connect /path/to/api_client.yaml "
                                            "(made on your Velociraptor server; docs/VELOCIRAPTOR.md)"}  # fmt: skip
    data, problem = read_config(Path(path).expanduser())
    stored = Path(path).expanduser() == stored_path()  # load_stored_config puts the stored copy in ENV too
    out: dict[str, Any] = {"configured": problem is None, "config": path,
                           "source": "stored copy" if stored else ENV}  # fmt: skip
    if problem:
        out["error"] = problem
    else:
        out["api"] = str(data["api_connection_string"])
    return out


def read_config(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """(the API client config, None) or (None, what is wrong with it)."""
    try:
        import yaml
    except ImportError:
        return None, f"the Velociraptor extra is not installed: {_EXTRA}"
    try:
        if path.stat().st_size > _MAX_CONFIG_BYTES:
            return None, f"{path} is larger than {_MAX_CONFIG_BYTES} bytes: not an API client config"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return None, f"cannot read {path} ({type(exc).__name__})"
    if not isinstance(data, dict):
        return None, f"{path} is not an API client config (a YAML mapping)"
    missing = [key for key in REQUIRED_KEYS if not data.get(key)]
    if missing:
        return None, (f"{path} is not an API client config: no {', '.join(missing)}. Make one on the "
                      "Velociraptor server: velociraptor config api_client --name crowdsentinel "
                      "--role administrator,api api_client.yaml")  # fmt: skip
    return data, None


def _reach_hint(api: str) -> str:
    if _LOOPBACK.match(api.strip()):
        return (f"the config points at {api}, this machine's loopback: tunnel to the server's API first "
                "(ssh -N -L 8001:127.0.0.1:8001 admin@<vr-server>), then check again")  # fmt: skip
    return (f"could not reach {api}: the server's API listens on 127.0.0.1 by default. Set API.bind_address "
            "on the server to an interface this machine can reach (firewall it to this machine), or tunnel "
            "and use api_connection_string: 127.0.0.1:8001 (docs/VELOCIRAPTOR.md)")  # fmt: skip


def _verdict(exc: BaseException) -> bool | None:
    """False: the server rejected the certificate; None: it could not be reached or asked."""
    code = getattr(exc, "code", None)
    name = getattr(code(), "name", "") if callable(code) else ""
    if name in {"UNAUTHENTICATED", "PERMISSION_DENIED"}:
        return False
    text = str(exc).lower()  # a server-side refusal comes back as text (VelociraptorClient: RuntimeError)
    if "permission" in text and "denied" in text:
        return False
    return None


async def check_async(path: Path, timeout: float = CHECK_SECONDS) -> dict[str, Any]:
    """One real API call with this config: the enrolled clients. `verified`: True (the server
    answered), False (it rejected the config), None (it could not be reached)."""
    data, problem = read_config(path)
    if problem:
        return {"verified": False, "error": problem}
    api = str(data["api_connection_string"])
    try:
        from src.clients.velociraptor_client import VelociraptorClient

        rows = await asyncio.wait_for(VelociraptorClient(str(path)).run_vql(LIST_CLIENTS_VQL), timeout)
    except ImportError:
        return {"verified": False, "api": api, "error": f"the Velociraptor extra is not installed: {_EXTRA}"}
    except Exception as exc:  # noqa: BLE001 - every failure is reported, never raised
        verdict = _verdict(exc)
        detail = "timed out" if isinstance(exc, TimeoutError) else f"{type(exc).__name__}: {str(exc)[:200]}"
        out = {"verified": verdict, "api": api, "error": detail}
        if verdict is None:
            out["hint"] = _reach_hint(api)
        return out
    hosts = [str(r.get("hostname") or r.get("client_id")) for r in rows if isinstance(r, dict)]
    return {"verified": True, "api": api, "clients": len(rows), "hostnames": hosts[:10]}


def _store(source: Path, dest: Path) -> None:
    created = not dest.parent.exists()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if created or dest.parent == Path.home() / ".crowdsentinel" / "velociraptor":
        os.chmod(dest.parent, 0o700)  # only a folder we made, or our own
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".api_client.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(source.read_bytes())
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


async def connect_async(source: str, timeout: float = CHECK_SECONDS) -> dict[str, Any]:
    """Check an API client config, then keep a private copy that the server and CLI load at start."""
    path = Path(source).expanduser()
    result = await check_async(path, timeout)
    if result["verified"] is False:
        return {"stored": False, **result}
    dest = stored_path()
    try:
        if path.resolve() != dest.resolve():
            _store(path, dest)
        else:
            os.chmod(dest, 0o600)
    except OSError as exc:
        return {"stored": False, **result, "error": f"cannot store a copy at {dest}: {exc.strerror or exc}"}
    os.environ[ENV] = str(dest)
    restart = "restart the CrowdSentinel MCP server: its 25 Velociraptor tools and 3 pivot tools register at start"
    return {"stored": True, **result, "stored_in": str(dest),
            "next": restart if result["verified"] else f"{result.get('hint', '')}; then {restart}"}  # fmt: skip


def connect(source: str, timeout: float = CHECK_SECONDS) -> dict[str, Any]:
    return asyncio.run(connect_async(source, timeout))
