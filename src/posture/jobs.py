"""Scans started from MCP: prepare, start, queue, run, status, cancel.

- `prepare` resolves the selector exactly as a scan would (scope, IR holds, eligibility) and says
  which hosts would be contacted and why the others would not, then returns a token (one use,
  PREPARE_TTL). `all` needs `confirm_all`. Held hosts are part of a prepared scan only with a
  person-signed hold grant the caller asked for (src/posture/gated.py); the grant's end is kept
  with the scan, and `start` and the run refuse once it has passed.
- `start` takes the token, re-resolves, and refuses unless the same hosts are still runnable and
  the scope file is unchanged; then the job is queued (`state/jobs/<id>.json`, plus a marker in
  `state/jobs/queued/` that a systemd path unit watches).
- `run_queue` runs queued jobs one at a time (a lock: one worker at a time), each in its own
  process group (`jobs run-one`) so `cancel` can stop it. A job scans only its prepared hosts,
  with every check of a CLI scan repeated at that moment.
- Who runs the queue: the worker unit when the server is the HTTP service (its sandbox never runs
  playbooks), else a detached process the server starts (stdio).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.data.vulndb import SCANNER_TOOLS
from src.posture.errors import PostureError
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.service import ServiceContext, _new_run_id, _refused, _select
from src.posture.setup.files import atomic_write
from src.posture.tooling import bin_dir

__all__ = ["SCANNER_TOOLS", "cancel", "list_jobs", "prepare", "run_one", "run_queue", "start", "status"]
PREPARE_TTL = timedelta(minutes=15)
MAX_PENDING = 200  # prepared tokens waiting at once; expired ones are pruned first
MAX_PENDING_PER_ACTOR = 20  # so one client cannot use them all
KILL_GRACE_SECONDS = 5
WORKER_UNIT = "crowdsentinel-posture-worker.path"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32}")
_JOB = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
QUEUED, RUNNING, FINISHED, FAILED, CANCELLED = "queued", "running", "finished", "failed", "cancelled"


class JobError(PostureError, ValueError):
    """A prepare token or job that cannot be used."""


def _dir(ctx: ServiceContext, *parts: str) -> Path:
    return ensure_private_dir(ctx.home.state_dir.joinpath("jobs", *parts))


def _write(path: Path, data: dict[str, Any]) -> None:
    atomic_write(path, json.dumps(data, sort_keys=True, indent=1).encode())


def _read(path: Path) -> dict[str, Any]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise JobError(f"no such job or token: {path.stem}") from exc
    with os.fdopen(fd, "rb") as handle:
        return json.loads(handle.read(1 << 20))


def _scope_digest(ctx: ServiceContext) -> str:
    path = ctx.home.scope_file
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def _plan(
    ctx: ServiceContext,
    selector: str,
    layers: tuple[str, ...] | list[str] = ("os_packages",),
    acknowledged: frozenset[str] = frozenset(),
) -> tuple[Any, tuple[Any, ...], list[dict[str, Any]]]:
    """`acknowledged`: IR holds a person acknowledged (the CLI's --ack-hold, or a signed MCP grant)."""
    from src.posture.scanning import platform_flags, scan_plan

    selection = _select(ctx, selector, acknowledged)
    windows, freebsd = platform_flags(layers)  # Windows: os_packages and config; FreeBSD: os_packages
    hosts, rows = scan_plan(ctx, selection, acknowledged, windows=windows, freebsd=freebsd)
    return selection, hosts, rows


def _holds_current(ctx: ServiceContext, until: str | None) -> None:
    from src.posture.gated import holds_current

    try:
        holds_current(ctx, until)
    except PostureError as exc:
        raise JobError(str(exc)) from exc


def _check_selector(selector: str, confirm_all: bool) -> None:
    if selector.strip() == "all" and not confirm_all:
        raise JobError(
            "selector `all` scans every in-scope host: prepare it with confirm_all=true, or name a group or host"
        )


def _data_ready(
    ctx: ServiceContext, scanners: tuple[str, ...], windows: bool = False, freebsd: bool = False
) -> dict[str, Any]:
    """Whether the data a scan needs is fresh: the scanners' databases, Microsoft's security
    update data (feed `msrc`) when Windows hosts would be scanned, and FreeBSD's VuXML (feed
    `vuxml`) when FreeBSD hosts would be."""
    from src.posture.data.commands import data_status

    status = data_status(ctx)
    stale = [d["db"] for d in status["databases"] if d["kind"] == "database" and d["db"] in scanners and not d["fresh"]]
    stale += [d["db"] for d in status["databases"] if windows and d["db"] == "msrc" and not d["fresh"]]
    stale += [d["db"] for d in status["databases"] if freebsd and d["db"] == "vuxml" and not d["fresh"]]
    return {"ready": not stale, "stale": stale}


def prepare(  # noqa: PLR0913 - the MCP posture_scan_prepare tool passes its parameters (tools/scan.py)
    ctx: ServiceContext,
    selector: str,
    actor: str,
    scanners: tuple[str, ...] = SCANNER_TOOLS,
    confirm_all: bool = False,
    layers: tuple[str, ...] = ("os_packages",),
    acknowledged: frozenset[str] = frozenset(),
    acknowledged_until: str | None = None,
) -> dict[str, Any]:
    """Which hosts a scan would contact now, and a one-use token to start exactly that scan
    (`acknowledged`: IR holds a person acknowledged with a signed grant, which ends at
    `acknowledged_until`: the scan is refused after that, even once queued)."""
    _check_selector(selector, confirm_all)
    unknown = [s for s in scanners if s not in SCANNER_TOOLS]
    if unknown or not scanners:
        raise JobError(f"scanners: one or more of {', '.join(SCANNER_TOOLS)}")
    from src.posture.scanning import SCAN_LAYERS

    if not layers or any(layer not in SCAN_LAYERS for layer in layers):
        raise JobError(f"layers: one or more of {', '.join(SCAN_LAYERS)}")
    selection, posix, rows = _plan(ctx, selector, layers, acknowledged)
    token = secrets.token_urlsafe(24)
    now = ctx.now()
    prepared = {
        "selector": selection.result.selector.raw,
        "scanners": list(scanners),
        "layers": list(layers),
        "acknowledged": sorted(acknowledged),
        "acknowledged_until": acknowledged_until if acknowledged else None,
        "hosts": sorted(h.name for h in posix),
        "scope_sha256": _scope_digest(ctx),
        "prepared_at": now.isoformat(),
        "expires_at": (now + PREPARE_TTL).isoformat(),
        "actor": actor,
    }
    if posix:
        _prune_prepared(ctx, actor)
        _write(_dir(ctx, "prepared") / f"{token}.json", prepared)
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action="scan_prepared",
        subject=prepared["selector"],
        detail={"hosts": prepared["hosts"], "scanners": list(scanners)},
    )
    return {
        "prepare_token": token if posix else None,
        "expires_at": prepared["expires_at"] if posix else None,
        "selector": prepared["selector"],
        "scanners": list(scanners),
        "will_scan": [{"host": h.name, "addresses": list(h.addresses), "groups": list(h.groups)} for h in posix],
        # hosts an administrator account (the audit identity) will also connect to: show the user first
        "administrator_connects": sorted(
            h.name
            for h in posix
            if h.has_audit_identity and ("config" in layers or ("integrity" in layers and h.is_windows))
        ),
        "not_run": rows,
        "refused": _refused(selection.result),
        "layers": list(layers),
        "layers_not_run": _layers_not_run(ctx, layers),
        "data": _data_ready(ctx, scanners, any(h.is_windows for h in posix), any(h.is_freebsd for h in posix))
        if "os_packages" in layers
        else {"ready": True, "stale": []},
        "note": "Read-only: fetches OS identity files and the package database from each host over SSH.",
    }


def _layers_not_run(ctx: ServiceContext, layers: tuple[str, ...]) -> list[dict[str, str]]:
    """Layers asked for that this scope will not let run, said before the scan rather than found after it."""
    from src.posture.errors import PostureError
    from src.posture.service import _installed_scope

    try:
        scope = _installed_scope(ctx)
    except (PostureError, OSError):  # an unreadable or changed scope refuses the scan itself when it starts
        return []
    if "network" in layers and (scope is None or not scope.network_scanning.allowed):
        return [{"layer": "network", "reason": "the scope does not allow network scanning "
                                               "(scope.yaml network_scanning: allowed: true)"}]  # fmt: skip
    return []


def _prune_prepared(ctx: ServiceContext, actor: str) -> None:
    pending = sorted(_dir(ctx, "prepared").glob("*.json"))
    for path in pending:
        try:
            if datetime.fromisoformat(_read(path)["expires_at"]) < ctx.now():
                path.unlink(missing_ok=True)
        except (JobError, ValueError, KeyError, OSError):
            path.unlink(missing_ok=True)
    remaining = list(_dir(ctx, "prepared").glob("*.json"))
    if len(remaining) >= MAX_PENDING:
        raise JobError(f"{MAX_PENDING} prepared scans are waiting: start or let them expire first")
    mine = sum(1 for path in remaining if _actor_of(path) == actor)
    if mine >= MAX_PENDING_PER_ACTOR:
        raise JobError(f"{actor} has {mine} prepared scans waiting: start or let them expire first")


def _actor_of(path: Path) -> str | None:
    try:
        return _read(path).get("actor")
    except (JobError, ValueError, OSError):
        return None


def _take_token(ctx: ServiceContext, token: str) -> dict[str, Any]:
    """Consume the token atomically (a rename: of two concurrent starts, one wins)."""
    if not _TOKEN.fullmatch(token or ""):
        raise JobError("not a prepare token")
    path = _dir(ctx, "prepared") / f"{token}.json"
    taken = path.with_name(f".{token}.{secrets.token_hex(4)}.taken")
    try:
        os.rename(path, taken)
    except FileNotFoundError as exc:
        raise JobError("unknown prepare token (each token starts one scan): prepare the scan again") from exc
    try:
        prepared = _read(taken)
    finally:
        taken.unlink(missing_ok=True)
    if datetime.fromisoformat(prepared["expires_at"]) < ctx.now():
        raise JobError("the prepare token expired: prepare the scan again")
    return prepared


def start(ctx: ServiceContext, token: str, actor: str) -> dict[str, Any]:
    """Queue the prepared scan, if nothing it depends on changed since it was prepared. A refusal
    is recorded in the ledger too."""
    try:
        prepared = _checked(ctx, token, actor)
    except JobError as exc:
        append_entry(
            ctx.home.ledger_file, actor=actor, action="scan_start_refused", subject="-", detail={"reason": str(exc)}
        )
        raise
    job_id = _new_run_id(ctx)
    job = {
        "job_id": job_id,
        "kind": "scan",
        "status": QUEUED,
        "selector": prepared["selector"],
        "scanners": prepared["scanners"],
        "layers": prepared.get("layers", ["os_packages"]),
        "acknowledged": prepared.get("acknowledged", []),
        "acknowledged_until": prepared.get("acknowledged_until"),
        "hosts": prepared["hosts"],
        "actor": actor,
        "queued_at": ctx.now().isoformat(),
    }
    _write(_dir(ctx) / f"{job_id}.json", job)
    (_dir(ctx, "queued") / job_id).touch(mode=0o600)
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action="scan_queued",
        subject=job_id,
        detail={"hosts": job["hosts"], "selector": job["selector"]},
    )
    kicked = kick(ctx)
    return {**_public(job), "runner": kicked}


REMEDIATION_KINDS = ("remediate_plan", "remediate_apply", "remediate_verify", "remediate_rollback")


def queue_remediation(ctx: ServiceContext, kind: str, actor: str, **request: Any) -> dict[str, Any]:
    """Queue a remediation step for the job runner (it contacts hosts and can take minutes):
    plan (selector + criteria), apply or verify (plan_id). Apply is gated again when it runs; an
    approval is never made here (CLI only)."""
    from src.posture.remediation.plans import PLAN_ID

    if kind not in REMEDIATION_KINDS:
        raise JobError(f"unknown remediation job {kind!r}")
    if "plan_id" in request and not PLAN_ID.fullmatch(str(request["plan_id"])):
        raise JobError("plan_id: a plan id as `remediate_list` shows it (plan-<run id>)")
    if len(str(request.get("selector", ""))) > 256:
        raise JobError("selector too long")
    job_id = _new_run_id(ctx)
    job: dict[str, Any] = {"job_id": job_id, "kind": kind, "status": QUEUED, "actor": actor, "queued_at": ctx.now().isoformat(),
           "request": request, "hosts": [], "selector": request.get("selector") or request.get("plan_id")}  # fmt: skip
    _write(_dir(ctx) / f"{job_id}.json", job)
    (_dir(ctx, "queued") / job_id).touch(mode=0o600)
    append_entry(ctx.home.ledger_file, actor=actor, action=f"{kind}_queued", subject=job_id, detail=request)
    return {**_public(job), "runner": kick(ctx)}


def queue_operation(ctx: ServiceContext, kind: str, actor: str, request: dict[str, Any]) -> dict[str, Any]:
    """Queue a posture operation (src/posture/operations.py: check-access, tool install, data
    refresh, SBOM re-match, network discovery, findings sync) for the job runner."""
    from src.posture import operations

    checked = operations.validate(kind, request)
    if kind == "check_access":
        _check_selector(checked["selector"], bool(request.get("confirm_all")))
    job_id = _new_run_id(ctx)
    job: dict[str, Any] = {"job_id": job_id, "kind": kind, "status": QUEUED, "actor": actor, "queued_at": ctx.now().isoformat(),
           "request": checked, "hosts": [], "selector": checked.get("selector")}  # fmt: skip
    _write(_dir(ctx) / f"{job_id}.json", job)
    (_dir(ctx, "queued") / job_id).touch(mode=0o600)
    append_entry(ctx.home.ledger_file, actor=actor, action=f"{kind}_queued", subject=job_id, detail=checked)
    return {**_public(job), "runner": kick(ctx)}


def _run_remediation(ctx: ServiceContext, job: dict[str, Any], actor: str) -> dict[str, Any]:
    from src.posture.remediation import commands
    from src.posture.remediation.planner import Criteria

    request = job["request"]
    if job["kind"] == "remediate_plan":
        criteria = Criteria(**request["criteria"])
        _holds_current(ctx, request.get("acknowledged_until"))
        held = frozenset(request.get("acknowledged") or ())
        result = commands.plan(ctx, request["selector"], actor, criteria, held, request.get("layer", "os_packages"))
        return {"plan_id": result["plan_id"], "sha256": result["sha256"], "status": result["status"],
                "hosts": {h["name"]: h["status"] for h in (result.get("plan") or {}).get("hosts", [])},
                "not_planned": result["not_planned"]}  # fmt: skip
    if job["kind"] == "remediate_rollback":
        result = commands.rollback(ctx, request["plan_id"], actor)
        return {"plan_id": result["plan_id"], "sha256": result["sha256"], "status": result["status"],
                "rollback_of": request["plan_id"]}  # fmt: skip
    if job["kind"] == "remediate_apply":
        result = commands.apply(ctx, request["plan_id"], actor)
        return {"plan_id": result["plan_id"], "status": result["status"], "halted": result["halted"],
                "hosts": {h["host"]: h["status"] for h in result["hosts"]}}  # fmt: skip
    result = commands.verify(ctx, request["plan_id"], actor)
    return {"plan_id": result["plan_id"], "status": result["status"], "fixed": result["fixed"],
            "addressed": result["addressed"]}  # fmt: skip


def _checked(ctx: ServiceContext, token: str, actor: str) -> dict[str, Any]:
    prepared = _take_token(ctx, token)
    if prepared.get("actor") != actor:
        raise JobError("this scan was prepared by another caller: prepare it yourself")
    if _scope_digest(ctx) != prepared["scope_sha256"]:
        raise JobError("the scope changed since the scan was prepared: prepare it again")
    _holds_current(ctx, prepared.get("acknowledged_until"))
    _, posix, _ = _plan(ctx, prepared["selector"], prepared.get("layers") or ("os_packages",),
                        frozenset(prepared.get("acknowledged") or ()))  # fmt: skip
    gone = sorted(set(prepared["hosts"]) - {h.name for h in posix})
    if gone:
        raise JobError(f"no longer runnable since prepare: {', '.join(gone[:10])}: prepare the scan again")
    return prepared


def _public(job: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in job.items() if k != "pid"}


def _job_path(ctx: ServiceContext, job_id: str) -> Path:
    if not _JOB.fullmatch(job_id or ""):
        raise JobError("not a job id")
    return _dir(ctx) / f"{job_id}.json"


def status(ctx: ServiceContext, job_id: str) -> dict[str, Any]:
    return _public(_read(_job_path(ctx, job_id)))


def list_jobs(ctx: ServiceContext, limit: int = 20) -> dict[str, Any]:
    paths = sorted(_dir(ctx).glob("*.json"), reverse=True)[: max(1, min(limit, 200))]
    jobs = []
    for path in paths:
        try:
            job = _read(path)
        except (JobError, ValueError, OSError):
            continue
        jobs.append(
            {k: job.get(k) for k in ("job_id", "status", "selector", "actor", "queued_at", "finished_at")}
            | {"kind": job.get("kind") or "scan"}
        )
    return {"jobs": jobs}


def cancel(ctx: ServiceContext, job_id: str, actor: str) -> dict[str, Any]:
    with _job_lock(ctx):
        path = _job_path(ctx, job_id)
        job = _read(path)
        if job["status"] == QUEUED:
            (_dir(ctx, "queued") / job_id).unlink(missing_ok=True)
        elif job["status"] == RUNNING and job.get("pid"):
            if _is_job_process(int(job["pid"]), job_id):  # never signal a reused pid
                _stop_tree(int(job["pid"]))
        else:
            return {**_public(job), "detail": f"already {job['status']}"}
        was_running = job["status"] == RUNNING
        job = {**job, "status": CANCELLED, "finished_at": ctx.now().isoformat(), "cancelled_by": actor}
        if was_running and job.get("kind") in REMEDIATION_KINDS:
            job["detail"] = (
                "cancelled while running: hosts may have changed (see remediate_status); the plan is used up"
            )
        _write(path, job)
    kind = job.get("kind") or "scan"
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action=f"{kind}_cancelled",
        subject=job_id,
        detail={"detail": job.get("detail")} if job.get("detail") else {},
    )
    return _public(job)


def _descendants(pid: int) -> list[int]:
    """Every process below `pid`, from /proc (ansible-runner's pexpect starts the playbook in a
    new session, so the job's process group alone would leave it running)."""
    children: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        children.setdefault(int(stat.rsplit(")", 1)[1].split()[1]), []).append(int(entry))
    found, frontier = [], [pid]
    while frontier:
        frontier = [child for parent in frontier for child in children.get(parent, [])]
        found += frontier
    return found


def _stop_tree(pid: int) -> None:
    """SIGTERM the job process and everything below it, SIGKILL what is left after the grace."""
    targets = [pid, *_descendants(pid)]  # collected first: children are reparented once it dies
    for target in targets:
        try:
            os.kill(target, signal.SIGTERM)
        except ProcessLookupError:
            continue
    deadline = time.monotonic() + KILL_GRACE_SECONDS
    while time.monotonic() < deadline and any(_alive(t) for t in targets):
        time.sleep(0.1)
    for target in targets:
        if _alive(target):
            try:
                os.kill(target, signal.SIGKILL)
            except ProcessLookupError:
                continue


def _alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


def _is_job_process(pid: int, job_id: str) -> bool:
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return False
    return b"run-one" in cmdline and job_id.encode() in cmdline


@contextmanager
def _job_lock(ctx: ServiceContext) -> Iterator[None]:
    fd = os.open(_dir(ctx) / ".jobs.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _cli() -> list[str]:
    return [str(bin_dir() / "crowdsentinel"), "posture"]


def kick(ctx: ServiceContext) -> str:
    """Make sure something runs the queue: the worker unit (HTTP service), else a detached
    process (its output to logs/, never to the MCP stdio stream)."""
    unit = ctx.home.named("crowdsentinel-posture-worker") + ".path"  # this home's (a team's carries its name)
    if load_posture_config(ctx.home).config.service.transport == "streamable-http" and _worker_active(unit):
        return f"worker unit ({unit})"
    log = ensure_private_dir(ctx.home.root / "logs") / "jobs.log"
    with open(log, "ab") as out:
        subprocess.Popen(
            [*_cli(), "jobs", "run-queue"],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=out,
            start_new_session=True,
            env={**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(ctx.home.root)},
        )
    return "detached runner"


def _worker_active(unit: str = WORKER_UNIT) -> bool:
    """Whether the worker's path unit is active (system manager in system mode, else the user's)."""
    from src.posture.generations import pins_honoured

    scope = ["--user"] if pins_honoured() else []
    try:
        result = subprocess.run(
            ["systemctl", *scope, "is-active", unit], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def run_queue(ctx: ServiceContext) -> dict[str, Any]:
    """Run queued jobs, oldest first, until none is left. One worker at a time: another one
    already running means there is nothing to do here."""
    ran: list[dict[str, Any]] = []
    while True:
        fd = os.open(_dir(ctx) / ".worker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:  # the holder re-checks the queue after releasing: nothing is lost
                return {"ran": ran, "detail": "another worker is running the queue"}
            while queued := _queued(ctx):
                ran.append(_run_guarded(ctx, queued[0]))
        finally:
            os.close(fd)
        if not _queued(ctx):  # a job queued while this worker was finishing is not left behind
            return {"ran": ran}


def _queued(ctx: ServiceContext) -> list[str]:
    names = []
    for entry in _dir(ctx, "queued").iterdir():
        if _JOB.fullmatch(entry.name):
            names.append(entry.name)
        else:
            entry.unlink(missing_ok=True)  # not ours: it would keep the worker unit firing
    return sorted(names)


def _run_guarded(ctx: ServiceContext, job_id: str) -> dict[str, Any]:
    """One job; a marker without a readable job is failed and removed, never blocks the queue."""
    from src.posture.exceptions import enforce_quietly
    from src.posture.webhooks import deliver_quietly

    try:
        return _run_child(ctx, job_id)
    except (JobError, ValueError, KeyError, OSError) as exc:
        (_dir(ctx, "queued") / job_id).unlink(missing_ok=True)
        return {"job_id": job_id, "exit": None, "error": f"not run: {exc}"}
    finally:
        enforce_quietly(ctx)  # expired exceptions reopen their findings (every timer job is a chance)
        deliver_quietly(ctx)  # the job's ledger events, sent while they are fresh


def _run_child(ctx: ServiceContext, job_id: str) -> dict[str, Any]:
    marker = _dir(ctx, "queued") / job_id
    with _job_lock(ctx):  # cancel takes this lock too: it sees queued (and nothing starts) or running with a pid
        job = _read(_job_path(ctx, job_id))
        orphan = job["status"] == RUNNING and job.get("pid") and _is_job_process(int(job["pid"]), job_id)
        if job["status"] not in {QUEUED, RUNNING} or orphan:  # cancelled, done, or still running from a dead worker
            marker.unlink(missing_ok=True)
            return {"job_id": job_id, "exit": None, "detail": job["status"]}
        child = subprocess.Popen(
            [*_cli(), "jobs", "run-one", job_id],
            stdin=subprocess.DEVNULL,
            stdout=None,  # inherited from the queue runner: logs/jobs.log or the worker unit's journal,
            stderr=None,  # never an MCP stdio stream (`kick` starts the runner with its output in logs/)
            start_new_session=True,
            env={**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(ctx.home.root)},
        )
        _write(
            _job_path(ctx, job_id), {**job, "status": RUNNING, "pid": child.pid, "started_at": ctx.now().isoformat()}
        )
    code = child.wait()
    marker.unlink(missing_ok=True)
    with _job_lock(ctx):  # a job process killed outright records nothing: say so
        job = _read(_job_path(ctx, job_id))
        if job["status"] in {QUEUED, RUNNING}:
            ended = {"status": FAILED, "error": f"the job process ended without an outcome (exit {code})"}
            final = {**job, **ended, "finished_at": ctx.now().isoformat()}
            final.pop("pid", None)
            _write(_job_path(ctx, job_id), final)
    return {"job_id": job_id, "exit": code}


def _operation_kinds() -> tuple[str, ...]:
    from src.posture import operations

    return operations.KINDS


def _run_job(ctx: ServiceContext, job: dict[str, Any], actor: str) -> dict[str, Any]:
    if job["kind"] in REMEDIATION_KINDS:
        return _run_remediation(ctx, job, actor)
    from src.posture import operations

    return operations.run(ctx, job["kind"], job["request"], actor)


def run_one(ctx: ServiceContext, job_id: str) -> dict[str, Any]:
    """Run one job (in its own process, started by run_queue) and record how it ended."""
    from src.posture.scanning import scan

    path = _job_path(ctx, job_id)
    with _job_lock(ctx):
        job = _read(path)
    if job["status"] not in {QUEUED, RUNNING}:
        return _public(job)
    actor = f"{job['actor']} (job {job_id})"
    try:
        if job.get("kind") in REMEDIATION_KINDS or job.get("kind") in _operation_kinds():
            try:
                outcome = {"status": FINISHED, "result": _run_job(ctx, job, actor)}
            except (KeyError, TypeError, ValueError, OSError) as exc:  # a malformed job never dies unrecorded
                raise PostureError(f"{type(exc).__name__}: {str(exc)[:200]}") from exc
        else:
            layers = tuple(job.get("layers") or ("os_packages",))
            _holds_current(ctx, job.get("acknowledged_until"))
            result = scan(
                ctx,
                job["selector"],
                actor,
                tuple(job["scanners"]),
                acknowledged=frozenset(job.get("acknowledged") or ()),
                only_hosts=frozenset(job["hosts"]),
                layers=layers,
            )
            outcome = {"status": FINISHED, "result": _summary(result)}
    except PostureError as exc:
        outcome = {"status": FAILED, "error": str(exc)}
        append_entry(
            ctx.home.ledger_file,
            actor=actor,
            action=f"{job.get('kind', 'scan')}_job_failed",
            subject=job_id,
            detail={"error": str(exc)[:300]},
        )
    with _job_lock(ctx):
        current = _read(path)
        if current["status"] == CANCELLED:
            return _public(current)
        final = {**current, **outcome, "finished_at": ctx.now().isoformat()}
        final.pop("pid", None)
        _write(path, final)
    return _public(final)


def _summary(result: dict[str, Any]) -> dict[str, Any]:
    """What a client needs to read the outcome (the findings themselves: posture_findings_query)."""
    return {
        "results": result["results"],
        "refused": [{"host": r.get("name"), "reasons": r.get("reasons")} for r in result["refused"]],
        "ingested": result["ingested"],
        "standing": result["standing"],
        "store": result["store"],
        "warnings": result["warnings"],
        "runs": [r.get("run_id") for r in result["runs"]],
    }
