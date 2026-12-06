"""Setup engine: declarative convergence of a posture controller.

Each step plans by probing the real system and diffing it against the desired state, applies only
that diff, then plans again: whatever is still pending afterwards means the step did not converge
and it fails. A re-run on a converged host changes nothing. Probes are the truth: recorded state is
never a reason to skip a step.

- Steps run in catalogue order, and every step's requirements must come earlier. A failed or
  blocked step blocks its dependants; independent steps still run.
- Check mode (`--check`) plans every step and applies nothing (exit 10 if anything is pending).
- Some changes only an operator can make (sign off a scope, merge an edited config). They are
  reported as `manual` (exit 4), never faked.
- One run at a time: an exclusive lock on `<home>/state/setup.lock`. A new run stops an earlier
  `posture setup` run of the same user and takes over (steps re-plan from disk, so it finishes what
  the earlier one left); a lock held by anything else makes the new run exit 1 and name the PID.

Exit codes are shared with setup.sh: 0 converged, 1 a step failed or the lock is held,
2 usage or answers invalid, 3 preflight failed, 4 manual actions outstanding, 10 check found
pending changes.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.errors import ConfigError, PostureError
from src.posture.generations import LockChoice, choose_lock, lock_digest, pins_honoured
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.scope import utc_now
from src.posture.setup.answers import Settings
from src.posture.setup.files import SetupState
from src.posture.toolstore.lockfile import Lockfile, load_lockfile

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_PREFLIGHT, EXIT_MANUAL, EXIT_CHECK_PENDING = 0, 1, 2, 3, 4, 10
OK, CHANGED, PENDING, SKIPPED, BLOCKED, MANUAL, FAILED = (
    "ok",
    "changed",
    "pending",
    "skipped",
    "blocked",
    "manual",
    "failed",
)
STATUSES = (OK, CHANGED, PENDING, SKIPPED, BLOCKED, MANUAL, FAILED)
PREFLIGHT = "preflight"
COMMAND_TIMEOUT = 120


class StepError(PostureError, RuntimeError):
    """A step cannot converge (e.g. a symlink where a directory belongs). The message is shown."""


class SetupBusyError(PostureError, RuntimeError):
    """Another setup run holds the lock."""


@dataclass(frozen=True)
class Change:
    action: str
    target: str
    detail: str = ""
    manual: bool = False  # only an operator can make this change
    diff: str | None = None
    payload: bytes | None = field(default=None, repr=False, compare=False)  # content to write; never reported

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "action": self.action,
            "target": self.target,
            "detail": self.detail,
            "manual": self.manual,
        }
        if self.diff:
            data["diff"] = self.diff
        return data


Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def run_command(
    argv: Sequence[str],
    *,
    timeout: int = COMMAND_TIMEOUT,
    env: dict[str, str] | None = None,
    input: str | None = None,
    cwd: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a fixed argv (no shell), output captured. stdin is `input`, or closed."""
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        input=input,
        stdin=None if input is not None else subprocess.DEVNULL,
        env=env,
        cwd=cwd,
    )


def find_program(name: str) -> str | None:
    """shutil.which, looked up when called (so a test can stand in for the machine's programs)."""
    return shutil.which(name)


@dataclass(frozen=True)
class SetupContext:
    settings: Settings
    check: bool
    actor: str
    run_id: str
    state: SetupState
    run: Runner = run_command
    which: Callable[[str], str | None] = find_program
    now: Callable[[], datetime] = utc_now
    lock: Lockfile | None = None  # this release's lockfile; None = the packaged one (tests inject their own)
    lock_request: str | None = None  # "rollback" | "upgrade" | None (setup/generations)
    lock_choice: LockChoice | None = None  # what tools and collections converge to (user mode)

    @property
    def home(self) -> PostureHome:
        return self.settings.home

    @property
    def release_lock(self) -> Lockfile:
        return self.lock or load_lockfile()

    @property
    def active_lock(self) -> Lockfile:
        """The lockfile tools and collections converge to: a pinned generation's, or the release's."""
        return self.lock_choice.lock if self.lock_choice else self.release_lock

    @property
    def system(self) -> bool:
        return self.settings.mode == "system"

    @property
    def lock_path(self) -> Path:
        """System mode runs as root and must not create the service account's home to lock it."""
        return self.settings.layout.lock if self.system else self.home.state_dir / "setup.lock"

    @property
    def log_dir(self) -> Path:
        return self.settings.layout.log_dir if self.system else self.home.logs_dir

    @classmethod
    def create(
        cls, settings: Settings, *, check: bool, actor: str, uninstall: bool = False, **overrides: Any
    ) -> SetupContext:
        """A context for one run. In user mode the lockfile choice (release, pinned generation or
        rollback target) is made here, so every step converges to the same one; an uninstall makes
        none, so a damaged generation can never stop it. ConfigError if a rollback has no target."""
        state = SetupState(settings.home.state_dir / "setup-state.json", writable=not check)
        ctx = cls(settings=settings, check=check, actor=actor, run_id=uuid.uuid4().hex, state=state, **overrides)
        if ctx.system and ctx.lock_request == "rollback":
            raise ConfigError(
                "system mode rolls back the package, not a pin: check out the previous release and run its "
                "setup as root (`--upgrade` is accepted and clears any pin in the service account's home)"
            )
        if uninstall or ctx.system or ctx.lock_choice is not None:
            return ctx
        choice = choose_lock(
            ctx.home, ctx.release_lock, ctx.lock_request, now=ctx.now(), actor=actor, honour_pins=pins_honoured()
        )
        return replace(ctx, lock_choice=choice)


class Step:
    """One unit of convergence. Subclasses set `id` and `requires` and implement plan/apply.

    plan() probes the real system (read-only) and returns what differs from the desired state.
    apply() makes the non-manual changes; the engine then calls plan() again to verify.
    """

    id: str = ""
    requires: tuple[str, ...] = ()
    privilege: str = "user"

    def skip_reason(self, _ctx: SetupContext) -> str | None:
        return None

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        raise NotImplementedError

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        raise NotImplementedError

    def describe(self, _ctx: SetupContext) -> str:
        return ""


@dataclass(frozen=True)
class StepResult:
    id: str
    status: str
    changes: tuple[Change, ...] = ()
    detail: str = ""
    duration_ms: int = 0
    unapplied: bool = False  # pending changes left because the step was not selected

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "changes": [change.to_dict() for change in self.changes],
            "detail": self.detail,
            "duration_ms": self.duration_ms,
        }


def _message(exc: BaseException) -> str:
    if isinstance(exc, PostureError):
        return str(exc)
    if isinstance(exc, OSError):
        return f"{exc.strerror or exc}{f' ({exc.filename})' if exc.filename else ''}"
    return f"{type(exc).__name__}: {exc}"


def _check_order(steps: Sequence[Step]) -> None:
    seen: set[str] = set()
    for step in steps:
        missing = [need for need in step.requires if need not in seen]
        if missing:
            raise ValueError(f"step {step.id} requires {', '.join(missing)}, which must come before it")
        seen.add(step.id)


def _dependencies(steps: Sequence[Step], wanted: set[str]) -> set[str]:
    by_id = {step.id: step for step in steps}
    needed: set[str] = set()
    queue = [need for step_id in wanted for need in by_id[step_id].requires]
    while queue:
        step_id = queue.pop()
        if step_id not in needed:
            needed.add(step_id)
            queue.extend(by_id[step_id].requires)
    return needed - wanted


def _describe(ctx: SetupContext, step: Step) -> str:
    """A step's one-line summary. A failure to describe never fails a step that converged."""
    try:
        return step.describe(ctx)
    except Exception:  # noqa: BLE001 - the detail line is informative only
        return ""


def _converge(ctx: SetupContext, step: Step, *, selected: bool) -> tuple[str, tuple[Change, ...], str, bool]:
    """(status, changes, detail, unapplied) for a step whose requirements are met."""
    reason = step.skip_reason(ctx)
    if reason:
        return SKIPPED, (), reason, False
    changes = step.plan(ctx)
    automatic = tuple(change for change in changes if not change.manual)
    if not automatic:
        return (MANUAL if changes else OK), changes, _describe(ctx, step), False
    if ctx.check:
        return PENDING, changes, "" if selected else "not selected; selected steps depend on it", False
    if not selected:
        return SKIPPED, changes, "not selected, but has pending changes that selected steps need", True
    step.apply(ctx, automatic)
    remaining = step.plan(ctx)
    left = [change for change in remaining if not change.manual]
    if left:
        return FAILED, changes, "did not converge: " + "; ".join(f"{c.action} {c.target}" for c in left), False
    manual = tuple(change for change in remaining if change.manual)
    return (MANUAL if manual else CHANGED), automatic + manual, _describe(ctx, step), False


def _run_step(
    ctx: SetupContext, step: Step, results: dict[str, StepResult], *, selected: bool, needed: bool
) -> StepResult:
    started = time.monotonic()
    if not (selected or needed):
        return StepResult(step.id, SKIPPED, detail="not selected")
    unmet = [need for need in step.requires if results[need].status in (FAILED, BLOCKED) or results[need].unapplied]
    if unmet:
        return StepResult(step.id, BLOCKED, detail=f"needs {', '.join(unmet)}")
    try:
        status, changes, detail, unapplied = _converge(ctx, step, selected=selected)
    except Exception as exc:  # noqa: BLE001 - one broken step must not stop independent ones
        status, changes, detail, unapplied = FAILED, (), _message(exc), False
    elapsed = int((time.monotonic() - started) * 1000)
    return StepResult(step.id, status, changes, detail, elapsed, unapplied)


def _exit_code(results: Sequence[StepResult], check: bool) -> int:
    statuses = {result.id: result.status for result in results}
    if statuses.get(PREFLIGHT) == FAILED:
        return EXIT_PREFLIGHT
    if FAILED in statuses.values() or BLOCKED in statuses.values():
        return EXIT_FAILED
    if check and PENDING in statuses.values():
        return EXIT_CHECK_PENDING
    return EXIT_MANUAL if MANUAL in statuses.values() else EXIT_OK


@contextmanager
def _run_lock(ctx: SetupContext, *, create: bool) -> Iterator[None]:
    """Exclusive per-home lock for applying runs. Check mode is read-only and takes no lock, and
    an uninstall never creates the home just to lock it."""
    if ctx.check or (not create and not ctx.lock_path.parent.is_dir()):
        yield
        return
    path = ensure_private_dir(ctx.lock_path.parent) / ctx.lock_path.name
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _take_over(fd, path)
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"{os.getpid()}\n".encode(), 0)
        # A run stopped by a newer one (SIGTERM) exits through its finally blocks: temp folders
        # go and child processes are killed. Only the main thread can set a signal handler.
        previous = None
        if threading.current_thread() is threading.main_thread():
            previous = signal.signal(signal.SIGTERM, _exit_on_sigterm)
        try:
            yield
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
    finally:
        os.close(fd)


TAKEOVER_WAIT_S = 10.0  # how long an earlier run gets to exit on SIGTERM before SIGKILL


def _exit_on_sigterm(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def _lock_holder(path: Path) -> int:
    """The pid the kernel says holds the flock on path (/proc/locks); 0 when it cannot tell. Not the
    pid written in the file: between a holder's flock and its write, that is the previous run's."""
    try:
        inode = str(os.stat(path).st_ino)
        lines = Path("/proc/locks").read_text().splitlines()
    except OSError:
        return 0
    for parts in (line.split() for line in lines):  # "1: FLOCK  ADVISORY  WRITE 12345 08:01:1234567 0 EOF"
        if len(parts) >= 6 and parts[1] == "FLOCK" and parts[4].isdigit() and parts[5].rsplit(":", 1)[-1] == inode:
            return int(parts[4])
    return 0


def _setup_run_argv(pid: int) -> list[bytes] | None:
    """The argv of pid when it is a `posture setup` process of this user (Linux /proc), else None."""
    try:
        owner = os.stat(f"/proc/{pid}").st_uid
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return None
    return argv if owner == os.getuid() and b"posture" in argv and b"setup" in argv else None


def _start_time(pid: int) -> str | None:
    """When pid started (field 22 of /proc/<pid>/stat), None once it is gone. A pid the kernel hands
    to a new process gets a new start time, so (pid, start time) names one process."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _stop_run(fd: int, pid: int, started: str) -> bool:
    """SIGTERM the earlier run and every process it started, SIGKILL what is left after the grace;
    True once this run holds the lock. Each process is signalled only while it still has the start
    time it had when found, so a reused pid is never hit. (No pidfd: uv's Python builds lack it.)"""
    from src.posture.jobs import _descendants  # local import: jobs pulls in most of posture

    # collected first: they are reparented once the run dies
    processes = [(child, _start_time(child)) for child in _descendants(pid)] + [(pid, started)]
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for target, target_started in processes:
            if target_started is not None and _start_time(target) == target_started:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(target, sig)
        if _locked_within(fd, TAKEOVER_WAIT_S):
            return True
    return False


def _locked_within(fd: int, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.2)


def _take_over(fd: int, path: Path) -> None:
    """A new run replaces an earlier setup run still holding the lock (a re-run must never be blocked
    by an old or hung one). Only a `posture setup` run of this user is stopped, never an uninstall
    and never anything else (quickstart, approvals, another user, a system without /proc)."""
    pid = _lock_holder(path)
    started = _start_time(pid) if pid else None  # before the argv check: what is checked is what is stopped
    argv = _setup_run_argv(pid) if started else None
    if started is None or argv is None:
        raise SetupBusyError(
            f"{path} is held by pid {pid or 'unknown'}: not a `posture setup` run of this user, or this "
            "system cannot tell; not stopping it"
        )
    if b"--uninstall" in argv:
        raise SetupBusyError(f"an uninstall (pid {pid}) holds {path}: let it finish, then run setup again")
    print(f"[setup] stopping the earlier setup run (pid {pid}) and taking over …", file=sys.stderr, flush=True)
    if not _stop_run(fd, pid, started):
        raise SetupBusyError(f"{path} is still held after the earlier run (pid {pid}) was stopped")


def _lock_digest(ctx: SetupContext) -> str:
    """The digest of the lockfile this run converged to (a pinned generation's, or the release's),
    computed the way generations record it."""
    return ctx.lock_choice.sha256 if ctx.lock_choice else lock_digest(ctx.release_lock)


def _write_log(ctx: SetupContext, results: Sequence[StepResult], summary: dict[str, Any]) -> Path:
    logs = ensure_private_dir(ctx.log_dir)
    path = logs / f"setup-{ctx.now().strftime('%Y%m%dT%H%M%SZ')}-{ctx.run_id[:8]}.jsonl"
    lines = [
        {
            "step": r.id,
            "status": r.status,
            "duration_ms": r.duration_ms,
            "changes": [{"action": c.action, "target": c.target, "manual": c.manual} for c in r.changes],
            "detail": r.detail,
        }
        for r in results
    ]
    lines.append({"run_id": ctx.run_id, "summary": summary})
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.writelines(json.dumps(line, sort_keys=True) + "\n" for line in lines)
    return path


def run_setup(
    ctx: SetupContext,
    steps: Sequence[Step],
    *,
    only: frozenset[str] | None = None,
    skip: frozenset[str] = frozenset(),
    uninstall: bool = False,
) -> dict[str, Any]:
    """Run the step catalogue (or a subset; dependencies of selected steps are still probed).

    With `uninstall`, the home is never created: no lock or log unless it already exists."""
    _check_order(steps)
    known = [step.id for step in steps]
    unknown = sorted((set(only or ()) | set(skip)) - set(known))
    if unknown:
        raise ConfigError(f"unknown setup step(s): {', '.join(unknown)} (known: {', '.join(known)})")
    if only is not None and not only:
        raise ConfigError(f"no setup step selected (known: {', '.join(known)})")
    selected = {step_id for step_id in known if (only is None or step_id in only) and step_id not in skip}
    needed = _dependencies(steps, selected) - skip  # an explicitly skipped step is the operator's call
    results: dict[str, StepResult] = {}
    # Per-step progress to stderr so a long step (feed refresh, tool pulls) doesn't look like a hang.
    # Stdout stays reserved for the JSON summary; the TTY check keeps JSON-script consumers clean.
    import sys

    show_progress = sys.stderr.isatty()
    with _run_lock(ctx, create=not uninstall):
        for step in steps:
            if show_progress:
                print(f"[setup] {step.id}: running …", file=sys.stderr, flush=True)
            results[step.id] = _run_step(ctx, step, results, selected=step.id in selected, needed=step.id in needed)
            if show_progress:
                r = results[step.id]
                print(f"[setup] {step.id}: {r.status} ({r.duration_ms} ms)", file=sys.stderr, flush=True)
        ordered = [results[step_id] for step_id in known]
        counts = {status: sum(1 for r in ordered if r.status == status) for status in STATUSES}
        summary = {**counts, "exit_code": _exit_code(ordered, ctx.check)}
        keep_log = not ctx.check and (not uninstall or ctx.log_dir.is_dir())
        log = str(_write_log(ctx, ordered, summary)) if keep_log else None
    return {
        "run_id": ctx.run_id,
        "operation": "uninstall" if uninstall else "setup",
        "mode": ctx.settings.mode,
        "check": ctx.check,
        "home": str(ctx.home.root),
        "lock_sha256": _lock_digest(ctx),
        "steps": [result.to_dict() for result in ordered],
        **summary,
        "log": log,
    }
