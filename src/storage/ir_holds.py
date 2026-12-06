"""IR host holds, write side. Posture reads them (src/posture/holds.py); the schema is shared
(src/shared/holds_schema.py), so a hold written here is one posture accepts.

When an investigation finds a host compromised, IR holds it: posture then changes nothing there
(remediation is refused; a scan needs an operator's acknowledgement naming the investigation)
until IR releases the hold, saying whether the evidence was collected.

2026-12-06: posture read this file but nothing on the IR side wrote it, so holds only existed if
someone wrote the JSON by hand. The file is IR's: ~/.crowdsentinel/ir/holds.json
(CROWDSENTINEL_IR_HOLDS_FILE overrides it), folder 700, file 600, replaced atomically under a lock,
so posture's trust checks (owner, permissions, no symlink) pass when both run as the same user, and
the CLI and the MCP server never lose each other's change.
"""

from __future__ import annotations

import getpass
import ipaddress
import json
import os
import socket
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.shared.holds_schema import HOLDS_VERSION, HeldHost, Hold, HoldsFile

MAX_FILE_BYTES = 16 * 1024 * 1024  # posture's own limit (src/posture/holds.py MAX_HOLDS_BYTES)


class HoldsWriteError(Exception):
    """The holds file could not be read or written; nothing was changed."""


def holds_file() -> Path:
    """Where IR keeps its holds (posture's ir_bridge.holds_file points here)."""
    override = os.environ.get("CROWDSENTINEL_IR_HOLDS_FILE")
    return Path(override).expanduser() if override else Path.home() / ".crowdsentinel" / "ir" / "holds.json"


def _default_folder() -> Path:
    return Path.home() / ".crowdsentinel" / "ir"


def _problems(exc: ValidationError) -> str:
    return "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'host'}: {e['msg']}" for e in exc.errors())


def _read(path: Path) -> tuple[Hold, ...]:
    if not path.exists():
        return ()
    if path.is_symlink() or not path.is_file():
        raise HoldsWriteError(f"{path} is not a regular file: posture would refuse it")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise HoldsWriteError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    try:
        return HoldsFile.model_validate(json.loads(path.read_text(encoding="utf-8"))).holds
    except (OSError, UnicodeDecodeError, ValueError) as exc:  # ValidationError is a ValueError
        raise HoldsWriteError(f"{path}: not a valid holds file ({type(exc).__name__}): fix or move it") from exc


def _write(path: Path, holds: tuple[Hold, ...]) -> None:
    content = HoldsFile(holds_version=HOLDS_VERSION, holds=holds).model_dump_json(indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".holds.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    created = not path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if created or path.parent == _default_folder():
        os.chmod(path.parent, 0o700)  # only a folder we made, or our own: posture checks every folder up
    lock = os.open(path.parent / f".{path.name}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:  # POSIX only; the IR server also starts where there is no fcntl (Windows)
            import fcntl
        except ImportError:
            fcntl = None
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock)


def _update(change: Callable[[tuple[Hold, ...]], tuple[tuple[Hold, ...], dict[str, Any]]]) -> dict[str, Any]:
    """Read, change and write the holds file under its lock; `change` returns (new holds, result)."""
    path = holds_file()
    try:
        with _locked(path):
            holds, result = change(_read(path))
            if result.pop("_write", True):
                _write(path, holds)
    except OSError as exc:
        raise HoldsWriteError(f"{path}: {exc.strerror or exc}") from exc
    return {**result, "holds_file": str(path)}


def ensure_file() -> Path:
    """An empty holds file when there is none yet, so posture's doctor sees IR's file (0 holds)."""
    path = holds_file()
    if not path.exists():
        _update(lambda holds: (holds, {}))
    return path


def _who() -> str:
    try:
        user = getpass.getuser()
    except (KeyError, OSError):  # a container uid with no name
        user = f"uid{os.getuid()}" if hasattr(os, "getuid") else "unknown"
    return f"{user}@{socket.gethostname()}"


def _names(host: HeldHost) -> set[str]:
    return {n.lower().rstrip(".") for n in (host.name, host.fqdn) if n}


def _addresses(host: HeldHost) -> set[str]:
    return {ipaddress.ip_address(a).compressed for a in host.addresses}  # 2001:DB8::1 == 2001:db8::1


def _name_agrees(x: str, y: str) -> bool:
    return x == y or (("." not in x or "." not in y) and x.split(".", 1)[0] == y.split(".", 1)[0])


def _covers(old: HeldHost, new: HeldHost) -> bool:
    """`old` already names everything `new` does: holding `new` again would add nothing (a further
    name of the host, ws-042.dmz.example beside ws-042.corp.example, is not covered: posture may
    know the host only by it)."""
    names = _names(old)
    return _addresses(new) <= _addresses(old) and all(any(_name_agrees(n, o) for o in names) for n in _names(new))


def _same_host(a: HeldHost, b: HeldHost) -> bool:
    """The same host as posture decides it (src/posture/holds.py identifies): a shared address, an
    equal name, or a short name equal to an FQDN's first label (ws-042 ~ ws-042.corp.example).
    2026-12-06 review: exact strings made a release miss a hold posture still applied."""
    if _addresses(a) & _addresses(b):
        return True
    return any(_name_agrees(x, y) for x in _names(a) for y in _names(b))


def _summary(hold: Hold) -> dict[str, Any]:
    return json.loads(hold.model_dump_json(exclude_none=True))


def place(
    investigation_id: str,
    name: str | None = None,
    fqdn: str | None = None,
    addresses: list[str] | tuple[str, ...] = (),
    reason: str = "",
    held_by: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Hold a host for an investigation. Holding it again for the same investigation changes nothing."""
    try:
        hold = Hold(
            investigation_id=investigation_id,
            host=HeldHost(name=name or None, fqdn=fqdn or None, addresses=tuple(addresses or ())),
            reason=reason or "",
            held_by=held_by or _who(),
            held_at=now or datetime.now(UTC),
        )
    except ValidationError as exc:
        return {"placed": False, "error": _problems(exc)}

    def change(holds: tuple[Hold, ...]) -> tuple[tuple[Hold, ...], dict[str, Any]]:
        moment = hold.held_at
        same = [h for h in holds if h.investigation_id == investigation_id and h.active(moment)
                and _covers(h.host, hold.host)]  # fmt: skip
        if same:
            return holds, {"placed": False, "already_held": True, "hold": _summary(same[0]), "_write": False}
        new = (*holds, hold)
        return new, {"placed": True, "hold": _summary(hold), "active_holds": sum(h.active(moment) for h in new)}

    try:
        return _update(change)
    except HoldsWriteError as exc:
        return {"placed": False, "error": str(exc)}


def release(
    investigation_id: str,
    evidence_collected: bool,
    name: str | None = None,
    fqdn: str | None = None,
    addresses: list[str] | tuple[str, ...] = (),
    released_by: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Release an investigation's active holds on a host (any identifier given matches), recording
    whether the evidence was collected. Posture may change the host again once released."""
    try:
        wanted = HeldHost(name=name or None, fqdn=fqdn or None, addresses=tuple(addresses or ()))
    except ValidationError as exc:
        return {"released": 0, "error": _problems(exc)}
    moment = now or datetime.now(UTC)

    def change(holds: tuple[Hold, ...]) -> tuple[tuple[Hold, ...], dict[str, Any]]:
        def matches(h: Hold) -> bool:
            return h.investigation_id == investigation_id and h.active(moment) and _same_host(h.host, wanted)

        hits = [h for h in holds if matches(h)]
        if not hits:
            return holds, {
                "released": 0,
                "error": f"no active hold of {investigation_id} on that host",
                "_write": False,
            }
        released = [Hold.model_validate({**h.model_dump(), "released_at": max(moment, h.held_at),
                                         "released_by": released_by or _who(),
                                         "evidence_collected": evidence_collected}) for h in hits]  # fmt: skip
        swap = dict(zip(map(id, hits), released, strict=True))
        new = tuple(swap.get(id(h), h) for h in holds)
        return new, {"released": len(released), "holds": [_summary(h) for h in released]}

    try:
        return _update(change)
    except HoldsWriteError as exc:
        return {"released": 0, "error": str(exc)}


def list_holds(active_only: bool = True, investigation_id: str | None = None, now: datetime | None = None) -> dict:
    """The holds in IR's file (active ones by default), newest first."""
    path = holds_file()
    try:
        holds = _read(path)
    except HoldsWriteError as exc:
        return {"error": str(exc), "holds_file": str(path)}
    moment = now or datetime.now(UTC)
    chosen = [h for h in holds if (not active_only or h.active(moment))
              and (investigation_id is None or h.investigation_id == investigation_id)]  # fmt: skip
    chosen.sort(key=lambda h: h.held_at, reverse=True)
    return {
        "holds_file": str(path),
        "exists": path.exists(),
        "active": sum(h.active(moment) for h in holds),
        "total": len(holds),
        "holds": [_summary(h) for h in chosen],
    }
