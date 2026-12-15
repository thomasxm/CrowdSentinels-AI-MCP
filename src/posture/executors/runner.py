"""Run a built-in posture playbook through ansible-runner (the embedded executor).

Inventory comes from the operator's own sources, so connection variables and secrets are resolved
by Ansible and never copied into posture files. Three layers keep the run inside what the scope
guard admitted:
1. `--limit` names only admitted, plainly named hosts (limits.py, eligibility.py).
2. Every playbook starts with a scope pin (scope_pin.yml). On the controller, with no connection,
   it checks each host's run-time target and connection against what was admitted, so a host
   whose inventory changed between the check and the run is never contacted.
3. Afterwards, any processed host outside the admitted list marks the run `scope_violation`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.posture.ee import COLLECTIONS_IN_IMAGE, SSH_IN_IMAGE, inventory_mounts, mount_path, run_mounts
from src.posture.executors.settings import (
    CONTROL_DIR_IN_IMAGE,
    SOCKET_PATH_MAX,
    SSH_CONTROL_NAME,
    enforced_extravars,
    run_envvars,
    ssh_executable,
)
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.segments import COMMON_ARGS_TEMPLATE, JUMP_ARGS_VAR
from src.posture.tooling import ansible_tool
from src.posture.toolstore.galaxy import ansible_env

PLAYBOOK_DIR = Path(__file__).resolve().parent.parent / "ansible" / "playbooks"
PIN_TASKS = "scope_pin.yml"
TASK_FILES = frozenset(
    {
        PIN_TASKS,
        "patch_identity.yml",
        "audit_identity.yml",
        "onboard_identity.yml",
        "winpatch_identity.yml",
        "windows_autostart_tasks.yml",
        "windows_files_tasks.yml",
    }
)  # imported by plays, never run alone
BUILTIN_PLAYBOOKS = frozenset(p.name for p in PLAYBOOK_DIR.glob("*.yml")) - TASK_FILES
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
MAX_DETAIL_CHARS = 300  # enough to explain a failure; full output stays in the run artefacts
_FAILURE_EVENTS = {"runner_on_unreachable", "runner_on_failed"}


@dataclass(frozen=True)
class RunRequest:
    run_id: str
    playbook: str
    hosts: tuple[str, ...]
    sources: tuple[str, ...]
    job_timeout: int
    idle_timeout: int
    forks: int | None = None
    pins: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # name -> {target, connection}
    extravars: Mapping[str, Any] = field(default_factory=dict)  # playbook inputs (fixed by posture, never inventory)
    identity: str = "scan"  # "patch" only for remediate_*, "audit" only for audit_* playbooks: _identity_extravars
    # files a play copies verbatim (`copy: src: {{ posture_run_dir }}/inputs/<name>`): content that must
    # never pass through extra vars, where Ansible would template it on the controller
    inputs: Mapping[str, bytes | Path] = field(default_factory=dict)  # a Path: a large file, copied
    # host -> ssh common args reaching it through its segment's jump host (src/posture/segments.py)
    jumps: Mapping[str, str] = field(default_factory=dict)
    pipelining: bool = True  # executor.ansible_runner.pipelining
    ssh_reuse: bool = False  # executor.ansible_runner.ssh_connection_reuse (_ssh_control_dir)


@dataclass(frozen=True)
class EeRun:
    """Run inside the execution environment image (src/posture/ee.py) with this runtime."""

    runtime: str  # the absolute path that was vetted; ansible-runner is given its name (see _engine_path)
    image: str  # the image id (immutable), never a tag
    network: str = "bridge"
    env: Mapping[str, str] = field(default_factory=dict)  # for the engine (posture's containers.conf)


@dataclass(frozen=True)
class HostResult:
    host: str
    status: str  # ok | unreachable | failed | skipped | not_run
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class RunOutcome:
    run_id: str
    playbook: str
    status: str  # ansible-runner status, or "scope_violation"
    rc: int | None
    hosts: tuple[HostResult, ...]
    unexpected_hosts: tuple[str, ...] = ()
    # host -> collector -> what a `collect: <name>` task returned (stdout, rc; slurp content; a
    # loop's items): host-controlled data, for posture's parsers only, never shown to an LLM as is
    outputs: dict[str, dict[str, Any]] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for result in self.hosts:
            counts[result.status] = counts.get(result.status, 0) + 1
        return {
            "run_id": self.run_id,
            "playbook": self.playbook,
            "status": self.status,
            "rc": self.rc,
            "hosts": [result.host for result in self.hosts],
            "counts": counts,
            "unexpected_hosts": list(self.unexpected_hosts),
        }


def _message(res: Any) -> Any:
    """A failed task's message; for a loop, the first item's (the task's own is only a summary
    such as "All items completed")."""
    if not isinstance(res, dict):
        return None
    items = [item.get("msg") for item in res.get("results") or [] if isinstance(item, dict)]
    return next((m for m in items if m), None) or res.get("msg")


OUTPUT_PREFIX = "collect: "
MAX_OUTPUT_CHARS = 8 << 20  # per collector and host
_OUTPUT_EVENTS = {"runner_on_ok", "runner_on_failed"}


def _stdout(item: dict[str, Any]) -> str:
    """A module's stdout; for win_powershell (no stdout), the strings its script wrote to the pipeline."""
    stdout = item.get("stdout")
    if not stdout and isinstance(item.get("output"), list):
        stdout = "\n".join(o for o in item["output"] if isinstance(o, str))
    return str(stdout or "")


def _output(res: dict[str, Any]) -> dict[str, Any]:
    def one(item: dict[str, Any]) -> dict[str, Any]:
        stdout = _stdout(item)
        return {
            "stdout": stdout[:MAX_OUTPUT_CHARS],
            "stderr": str(item.get("stderr") or "")[:MAX_OUTPUT_CHARS],
            "msg": "" if item.get("msg") is None else str(item["msg"])[:4096],  # ansible-core 2.19+: native 0
            "truncated": len(stdout) > MAX_OUTPUT_CHARS,
            "rc": item.get("rc"),
            "content": str(item.get("content") or "")[:MAX_OUTPUT_CHARS],  # slurp (base64)
            "item": str(item.get("item") or "")[:4096] if not isinstance(item.get("item"), dict) else "",
            "skipped": bool(item.get("skipped")),
            "failed": bool(item.get("failed")),
        }

    found = one(res)
    if isinstance(res.get("results"), list):
        found["results"] = [one(r) for r in res["results"] if isinstance(r, dict)][:10_000]
        # modules that report plain strings (dnf: "Installed: <nevra>"), capped like stdout
        found["lines"] = [str(r)[:4096] for r in res["results"] if isinstance(r, str)][:10_000]
    return found


def _collected_outputs(runner: Any, hosts: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """What the `collect: <name>` tasks returned, per host (only the run's own hosts)."""
    outputs: dict[str, dict[str, Any]] = {}
    for event in runner.events:
        if event.get("event") not in _OUTPUT_EVENTS:
            continue
        data = event.get("event_data") or {}
        task, host = str(data.get("task") or ""), str(data.get("host") or "")
        if task.startswith(OUTPUT_PREFIX) and host in hosts and isinstance(data.get("res"), dict):
            found = _output(data["res"])
            if event.get("event") == "runner_on_failed":  # ansible-core 2.19 leaves `failed` out of the result
                found = {**found, "failed": True}
            outputs.setdefault(host, {})[task[len(OUTPUT_PREFIX) :]] = found
    return outputs


def _failure_details(runner: Any) -> dict[str, str]:
    details: dict[str, str] = {}
    for event in runner.events:
        if event.get("event") not in _FAILURE_EVENTS:
            continue
        data = event.get("event_data") or {}
        if not data.get("host"):
            continue
        message = " ".join(str(_message(data.get("res")) or event.get("event")).split())
        details.setdefault(str(data["host"]), message[:MAX_DETAIL_CHARS])
    return details


def _host_results(
    stats: dict[str, Any], details: dict[str, str], hosts: tuple[str, ...], run_status: str = "successful"
) -> tuple[HostResult, ...]:
    def has(key: str, host: str) -> bool:
        return bool((stats.get(key) or {}).get(host))

    unfinished = (
        f"run {run_status} before this host finished" if run_status in {"timeout", "canceled", BUDGET_STATUS} else None
    )
    results = []
    for host in hosts:
        if has("dark", host):
            results.append(HostResult(host, "unreachable", details.get(host)))
        elif has("failures", host):
            results.append(HostResult(host, "failed", details.get(host)))
        elif has("ok", host) or has("changed", host):
            results.append(HostResult(host, "ok"))
        elif has("skipped", host):
            results.append(HostResult(host, "skipped"))
        else:
            results.append(HostResult(host, "not_run", unfinished or "not processed by the run"))
    return tuple(results)


def _validate(request: RunRequest) -> None:
    if not RUN_ID.fullmatch(request.run_id):
        raise ValueError(f"invalid run id {request.run_id!r}")
    if request.playbook not in BUILTIN_PLAYBOOKS:
        raise ValueError(f"unknown playbook {request.playbook!r} (built-in: {sorted(BUILTIN_PLAYBOOKS)})")
    if not request.hosts:
        raise ValueError("refusing to run with no hosts: an empty --limit would mean every host")
    if set(request.pins) != set(request.hosts):
        raise ValueError("every host needs exactly one scope pin")
    if request.identity not in IDENTITIES:
        raise ValueError(f"unknown identity {request.identity!r}")
    if not set(request.jumps) <= set(request.hosts):
        raise ValueError("a jump route names a host the run does not include")
    if any(not str(args).startswith("-o 'ProxyCommand=") for args in request.jumps.values()):
        raise ValueError("a jump route may only set ProxyCommand")
    if any(not INPUT_NAME.fullmatch(name) for name in request.inputs):
        raise ValueError("input file names: letters, digits, `._-`, no path")
    _validate_identity(request)


def _validate_identity(request: RunRequest) -> None:
    """Each identity runs its own family of playbooks, and no other identity runs them."""
    windows_patch = request.playbook.startswith(WINPATCH_PLAYBOOK_PREFIX)
    if (request.identity == "winpatch") != windows_patch:
        raise ValueError("the Windows patch identity runs remediate_windows_* playbooks only, and only it runs them")
    if (request.identity == "patch") != (request.playbook.startswith(PATCH_PLAYBOOK_PREFIX) and not windows_patch):
        raise ValueError("the patch identity runs remediate_* playbooks only, and only it runs them")
    if (request.identity == "audit") != request.playbook.startswith(AUDIT_PLAYBOOK_PREFIX):
        raise ValueError("the audit identity runs audit_* playbooks only, and only it runs them")
    if (request.identity == "onboard") != request.playbook.startswith(ONBOARD_PLAYBOOK_PREFIX):
        raise ValueError("the onboard identity runs onboard_* playbooks only, and only it runs them")


IDENTITIES = ("scan", "patch", "audit", "onboard", "winpatch")
WINPATCH_PLAYBOOK_PREFIX = "remediate_windows_"
AUDIT_PLAYBOOK_PREFIX = "audit_"
ONBOARD_PLAYBOOK_PREFIX = "onboard_"
INPUT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
PATCH_PLAYBOOK_PREFIX = "remediate_"
INPUT_PREFIXES = ("posture_collect", "posture_remediate", "posture_onboarding")  # playbook inputs a request may pass


def _identity_extravars(identity: str) -> dict[str, Any]:
    """Scan runs never escalate: scan identities use exact `sudo -n` commands instead. Patch runs connect as the host's own `posture_patch_user` with its key and escalate
    with sudo (NOPASSWD: posture never handles a become password). Extra vars outrank inventory
    and play vars, so neither a host's vars nor a playbook can change this."""
    if identity == "scan":
        return {"ansible_become": False}
    if identity == "audit":  # Windows over PSRP as the host's posture_audit_user (audit_identity.yml checks it)
        return {
            "ansible_user": "{{ posture_audit_user }}",
            "ansible_password": "{{ lookup('ansible.builtin.file', posture_audit_password_file) }}",
            "ansible_become": False,
            # the administrator's credential stays with posture: no delegation (CredSSP/forwardable
            # tickets are refused by audit_identity.yml), the default endpoint, the certificate checked
            "ansible_psrp_negotiate_delegate": False,
            "ansible_psrp_configuration_name": "Microsoft.PowerShell",
            "ansible_psrp_cert_validation": "validate",
        }
    if identity == "winpatch":  # Windows over PSRP as the host's posture_patch_user (winpatch_identity.yml checks it)
        return {
            "ansible_user": "{{ posture_patch_user }}",
            "ansible_password": "{{ lookup('ansible.builtin.file', posture_patch_password_file) }}",
            "ansible_become": False,
            # as the audit identity: the credential stays with posture (no delegation), the default
            # endpoint, the certificate checked
            "ansible_psrp_negotiate_delegate": False,
            "ansible_psrp_configuration_name": "Microsoft.PowerShell",
            "ansible_psrp_cert_validation": "validate",
        }
    if identity == "onboard":  # the organisation's own admin account, used only to prepare a host (onboarding)
        return {
            "ansible_user": "{{ posture_onboard_user }}",
            "ansible_ssh_private_key_file": "{{ posture_onboard_private_key_file }}",
            "ansible_become": True,
            "ansible_become_method": "sudo",
            "ansible_become_user": "root",
            "ansible_become_password": "",
            "ansible_become_flags": "-n",
        }
    return {
        "ansible_user": "{{ posture_patch_user }}",
        "ansible_ssh_private_key_file": "{{ posture_patch_private_key_file }}",
        "ansible_become": True,
        "ansible_become_method": "sudo",
        "ansible_become_user": "root",
        "ansible_become_password": "",
        "ansible_become_flags": "-n",
    }


BUDGET_STATUS = "stopped_collection_budget"
BUDGET_SLACK = 64 << 20  # events, logs and small fetches on top of the per-host allowance
BUDGET_CHECK_SECONDS = 1.0
PEXPECT_TIMEOUT = 1  # ansible-runner calls cancel_callback once per this many seconds (default 5)


def collect_budget(request: RunRequest) -> int | None:
    """Bytes a run may fetch into collected/: `posture_collect_budget_bytes` (else
    `posture_collect_max_bytes`) per host, plus slack; None for playbooks that fetch nothing."""
    per_host = request.extravars.get("posture_collect_budget_bytes") or request.extravars.get(
        "posture_collect_max_bytes"
    )
    if not isinstance(per_host, int) or isinstance(per_host, bool) or per_host <= 0:
        return None
    return per_host * max(1, len(request.hosts)) + BUDGET_SLACK


class _BudgetGuard:
    """ansible-runner's cancel_callback: stops the run once what it wrote (collected/ and the event
    artifacts, which hold module output) outgrows the budget, so a host cannot fill the controller's
    disk or memory by serving something endless where a file or output was expected. A custom
    callback replaces ansible-runner's own SIGINT/SIGTERM handling, so that is kept here too."""

    def __init__(self, folders: tuple[Path, ...], budget: int, signalled: Any = None) -> None:
        self.folders, self.budget, self.signalled = folders, budget, signalled
        self.exceeded, self._last = False, 0.0

    def _size(self) -> int:
        total = 0
        for folder in self.folders:
            for root, _dirs, files in os.walk(folder):
                for name in files:
                    try:
                        total += os.lstat(os.path.join(root, name)).st_size
                    except OSError:
                        continue
        return total

    def __call__(self) -> bool:
        if self.signalled is not None and self.signalled():
            return True
        now = time.monotonic()
        if not self.exceeded and now - self._last >= BUDGET_CHECK_SECONDS:
            self._last = now
            self.exceeded = self._size() > self.budget
        return self.exceeded


def run_playbook(request: RunRequest, home: PostureHome, ee: EeRun | None = None) -> RunOutcome:
    """Run one built-in playbook against exactly `request.hosts`. Blocking; returns the outcome."""
    _validate(request)
    if ee is None and ansible_tool("ansible-playbook") is None:
        raise RuntimeError("ansible-playbook not found in posture's environment or on PATH")
    import ansible_runner  # heavy import, only when a run actually happens

    data_dir = ensure_private_dir(home.runs_dir / request.run_id)
    os.chmod(data_dir, 0o700)
    if request.inputs:
        inputs = ensure_private_dir(data_dir / "inputs")
        for name, content in request.inputs.items():
            fd = os.open(inputs / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as handle:
                if isinstance(content, Path):  # copied, never linked (removed after the run): what the play sends
                    with open(os.open(content, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
                        shutil.copyfileobj(source, handle, 1 << 20)
                else:
                    handle.write(content)
    managed_cfg = home.ansible_config if home.ansible_config.is_file() else None
    optional: dict[str, Any] = {"forks": request.forks} if request.forks else {}
    budget = collect_budget(request)
    guard = None
    if budget:
        from ansible_runner.utils import signal_handler  # what ansible-runner installs without a callback

        guard = _BudgetGuard((data_dir / "collected", data_dir / "artifacts"), budget, signal_handler())
        optional = {**optional, "cancel_callback": guard}
    try:
        if ee is not None:
            optional = {**optional, **_ee_options(request, home, data_dir, ee)}
        with _engine_path(ee), _ssh_control_dir(request, ee) as control_dir:
            runner = _invoke(
                ansible_runner, request, home, data_dir, managed_cfg, optional, ee, control_dir=control_dir
            )
    finally:
        _scrub_artifacts(data_dir)
        for name, content in request.inputs.items():  # a large file's copy is not kept with the run
            if isinstance(content, Path):
                (data_dir / "inputs" / name).unlink(missing_ok=True)
    if not isinstance(runner, ansible_runner.Runner):  # streaming modes (Transmitter/Worker/...) are never used
        raise RuntimeError(f"unexpected ansible-runner result type {type(runner).__name__}")
    stats = runner.stats or {}
    unexpected = tuple(sorted(set(stats.get("processed") or {}) - set(request.hosts)))
    status = "scope_violation" if unexpected else BUDGET_STATUS if guard and guard.exceeded else str(runner.status)
    return RunOutcome(
        run_id=request.run_id,
        playbook=request.playbook,
        status=status,
        rc=runner.rc,
        hosts=_host_results(stats, _failure_details(runner), request.hosts, status),
        unexpected_hosts=unexpected,
        outputs=_collected_outputs(runner, request.hosts),
    )


@contextmanager
def _engine_path(ee: EeRun | None) -> Iterator[None]:
    """ansible-runner starts the engine by name (that is how it recognises container mode), found
    on this process's PATH: put the vetted binary's directory first for the run."""
    if ee is None:
        yield
        return
    previous = os.environ.get("PATH", "")
    os.environ["PATH"] = os.pathsep.join([str(Path(ee.runtime).parent), previous])
    try:
        yield
    finally:
        os.environ["PATH"] = previous


# where a run's socket directory goes: fixed paths, never read from the environment (a value from
# XDG_RUNTIME_DIR would steer the sockets, and Ansible would template it inside ansible_ssh_args)
RUNTIME_DIR = "/run/user/{uid}"  # the login session's private directory (systemd-logind)
FALLBACK_SOCKET_BASE = "/tmp"  # noqa: S108 - short on purpose (TMPDIR can be too long for a socket); the run's dir in it is mkdtemp, 0700
SOCKET_DIR_NAME = len("pcm-") + 8  # mkdtemp's name: the prefix and 8 random characters
SSH_BIND_SUFFIX = 17  # a master first binds <ControlPath>.<16 random characters>, then renames it
MASTER_EXIT_TIMEOUT = 5  # seconds for all of a run's `ssh -O exit` together (they run at once)


@contextmanager
def _ssh_control_dir(request: RunRequest, ee: EeRun | None) -> Iterator[str | None]:
    """Connection reuse (executor.ansible_runner.ssh_connection_reuse): the directory holding this
    run's master sockets, made for the run alone, and closed and removed after it whether it
    succeeds, fails, times out or is cancelled. In an execution environment the container's own
    /tmp: the container is the run's, so its masters and sockets end with it. None when reuse is
    off, and for runs through jump hosts: %C names a socket by user, address and port only, and two
    routes can lead to the same address."""
    if not request.ssh_reuse or request.jumps:
        yield None
        return
    if ee is not None:
        yield CONTROL_DIR_IN_IMAGE
        return
    control_dir = tempfile.mkdtemp(prefix="pcm-", dir=_socket_base())  # 0700, new
    try:
        yield control_dir
    finally:
        try:
            _close_masters(control_dir)
        finally:  # removed even if closing is interrupted
            shutil.rmtree(control_dir, ignore_errors=True)


def _socket_base() -> str:
    """/run/user/<uid> when it is this user's own directory, closed to everyone else (its parents
    are root's) and short enough; otherwise /tmp (sticky; the run's directory in it is 0700)."""
    runtime = RUNTIME_DIR.format(uid=os.getuid())
    if len(runtime) + 1 + SOCKET_DIR_NAME + 1 + SSH_CONTROL_NAME + SSH_BIND_SUFFIX > SOCKET_PATH_MAX:
        return FALLBACK_SOCKET_BASE
    try:
        info = os.stat(runtime, follow_symlinks=False)
    except OSError:
        return FALLBACK_SOCKET_BASE
    private = stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
    return runtime if private else FALLBACK_SOCKET_BASE


def _close_masters(control_dir: str) -> None:
    """Ask each of the run's masters to exit now rather than after ControlPersist, all at once and
    within MASTER_EXIT_TIMEOUT in total. One that does not answer loses its socket with the
    directory, and exits once ControlPersist runs out."""
    ssh = ssh_executable()  # the ssh the run used
    closing = []
    for path in _sockets(control_dir):
        try:
            closing.append(subprocess.Popen(  # -F /dev/null: no ssh_config; the literal path needs no host
                [ssh, "-F", "/dev/null", "-o", f"ControlPath={path}", "-O", "exit", "posture-run"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ))  # fmt: skip
        except OSError:
            continue
    deadline = time.monotonic() + MASTER_EXIT_TIMEOUT
    for process in closing:
        try:
            process.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _sockets(directory: str) -> list[str]:
    """The Unix sockets directly in `directory` (never through a link)."""
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return []
    found = []
    for entry in entries:
        try:
            if stat.S_ISSOCK(entry.stat(follow_symlinks=False).st_mode):
                found.append(entry.path)
        except OSError:
            continue
    return found


def _ee_options(request: RunRequest, home: PostureHome, data_dir: Path, ee: EeRun) -> dict[str, Any]:
    """ansible-runner's container mode: the run directory at /runner, the playbooks and run
    settings read-only (an inventory script running in the container cannot rewrite what runs),
    everything else read-only at its own path, no capabilities, never a pull."""
    project = ensure_private_dir(data_dir / "project")
    for playbook in PLAYBOOK_DIR.glob("*.yml"):
        shutil.copyfile(playbook, project / playbook.name)
        os.chmod(project / playbook.name, 0o444)
    settings_dir = ensure_private_dir(data_dir / "env")  # ansible-runner writes extravars here before starting
    read_only = [f"{mount_path(project)}:/runner/project:ro", f"{mount_path(settings_dir)}:/runner/env:ro"]
    return {
        "process_isolation": True,
        "process_isolation_executable": Path(ee.runtime).name,  # ansible-runner recognises containers by name
        "container_image": ee.image,
        "container_volume_mounts": [
            *read_only,
            *run_mounts(home),
            *inventory_mounts(request.sources, data_dir / "inventory"),
        ],
        "container_options": [
            f"--network={ee.network}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pull=never",
        ],
    }


def _invoke(  # noqa: PLR0913 - control_dir is the run's socket dir, made in run_playbook
    ansible_runner: Any,
    request: RunRequest,
    home: PostureHome,
    data_dir: Path,
    managed_cfg,
    optional,
    ee=None,
    *,
    control_dir: str | None = None,
) -> Any:
    """ansible-runner finds `ansible-playbook` through the run's PATH, which puts posture's own
    environment first (tooling.py). Its `binary=` option is not used: it switches to raw mode.
    In the execution environment the image's own ansible, collections and ssh are used."""
    envvars = run_envvars(
        home.known_hosts, managed_cfg, ansible_env(home), pipelining=request.pipelining, control_dir=control_dir
    )
    extravars = {
        **{k: v for k, v in request.extravars.items() if k.startswith(INPUT_PREFIXES)},  # playbook inputs
        **enforced_extravars(home.known_hosts, pipelining=request.pipelining, control_dir=control_dir),  # always win
        **_identity_extravars(request.identity),
        "posture_pins": {k: dict(v) for k, v in request.pins.items()},
        "posture_run_dir": "/runner" if ee is not None else str(data_dir),  # where a play may fetch to
    }
    if request.jumps:  # per host: Ansible templates connection variables in each host's context
        extravars |= {JUMP_ARGS_VAR: dict(request.jumps), "ansible_ssh_common_args": COMMON_ARGS_TEMPLATE}
    location = {"project_dir": str(PLAYBOOK_DIR)}
    if ee is not None:
        envvars = {k: v for k, v in envvars.items() if k not in {"PATH", "ANSIBLE_COLLECTIONS_PATHS"}}
        envvars |= {"ANSIBLE_COLLECTIONS_PATH": COLLECTIONS_IN_IMAGE, "ANSIBLE_LOCAL_TEMP": "/runner/.ansible-tmp"}
        envvars |= dict(ee.env)  # read by the engine ansible-runner starts
        extravars["ansible_ssh_executable"] = SSH_IN_IMAGE
        location = {}  # <run dir>/project, mounted at /runner/project
    return ansible_runner.run(
        private_data_dir=str(data_dir),
        playbook=request.playbook,
        inventory=list(request.sources),
        limit=",".join(request.hosts),
        extravars=extravars,
        envvars=envvars,
        settings={
            "job_timeout": request.job_timeout,
            "idle_timeout": request.idle_timeout,
            "pexpect_timeout": PEXPECT_TIMEOUT,
        },
        quiet=True,
        **location,
        **optional,
    )


def _scrub_artifacts(data_dir: Path) -> None:
    """ansible-runner records the whole process environment in artifacts/<ident>/command. It can
    hold cloud credentials used by dynamic inventories, so values are redacted (names are kept)."""
    for command_file in data_dir.glob("artifacts/*/command"):
        try:
            record = json.loads(command_file.read_text())
        except (OSError, ValueError):
            command_file.unlink(missing_ok=True)  # unreadable: drop rather than keep possible secrets
            continue
        if isinstance(record, dict) and isinstance(record.get("env"), dict):
            redacted = {**record, "env": dict.fromkeys(record["env"], "<redacted>")}
            command_file.write_text(json.dumps(redacted))
            os.chmod(command_file, 0o600)
