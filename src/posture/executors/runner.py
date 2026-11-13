"""Run a built-in posture playbook through ansible-runner (plan §4.2; embedded executor, D1).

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
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.posture.executors.settings import enforced_extravars, run_envvars
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.tooling import ansible_tool
from src.posture.toolstore.galaxy import ansible_env

PLAYBOOK_DIR = Path(__file__).resolve().parent.parent / "ansible" / "playbooks"
PIN_TASKS = "scope_pin.yml"
BUILTIN_PLAYBOOKS = frozenset(p.name for p in PLAYBOOK_DIR.glob("*.yml")) - {PIN_TASKS}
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


def _failure_details(runner: Any) -> dict[str, str]:
    details: dict[str, str] = {}
    for event in runner.events:
        if event.get("event") not in _FAILURE_EVENTS:
            continue
        data = event.get("event_data") or {}
        if not data.get("host"):
            continue
        message = " ".join(str((data.get("res") or {}).get("msg") or event.get("event")).split())
        details.setdefault(str(data["host"]), message[:MAX_DETAIL_CHARS])
    return details


def _host_results(
    stats: dict[str, Any], details: dict[str, str], hosts: tuple[str, ...], run_status: str = "successful"
) -> tuple[HostResult, ...]:
    def has(key: str, host: str) -> bool:
        return bool((stats.get(key) or {}).get(host))

    unfinished = f"run {run_status} before this host finished" if run_status in {"timeout", "canceled"} else None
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


def run_playbook(request: RunRequest, home: PostureHome) -> RunOutcome:
    """Run one built-in playbook against exactly `request.hosts`. Blocking; returns the outcome."""
    _validate(request)
    if ansible_tool("ansible-playbook") is None:
        raise RuntimeError("ansible-playbook not found in posture's environment or on PATH")
    import ansible_runner  # heavy import, only when a run actually happens

    data_dir = ensure_private_dir(home.runs_dir / request.run_id)
    os.chmod(data_dir, 0o700)
    managed_cfg = home.ansible_config if home.ansible_config.is_file() else None
    optional = {"forks": request.forks} if request.forks else {}
    try:
        runner = _invoke(ansible_runner, request, home, data_dir, managed_cfg, optional)
    finally:
        _scrub_artifacts(data_dir)
    if not isinstance(runner, ansible_runner.Runner):  # streaming modes (Transmitter/Worker/...) are never used
        raise RuntimeError(f"unexpected ansible-runner result type {type(runner).__name__}")
    stats = runner.stats or {}
    unexpected = tuple(sorted(set(stats.get("processed") or {}) - set(request.hosts)))
    status = "scope_violation" if unexpected else str(runner.status)
    return RunOutcome(
        run_id=request.run_id,
        playbook=request.playbook,
        status=status,
        rc=runner.rc,
        hosts=_host_results(stats, _failure_details(runner), request.hosts, status),
        unexpected_hosts=unexpected,
    )


def _invoke(ansible_runner: Any, request: RunRequest, home: PostureHome, data_dir: Path, managed_cfg, optional) -> Any:
    """ansible-runner finds `ansible-playbook` through the run's PATH, which puts posture's own
    environment first (tooling.py). Its `binary=` option is not used: it switches to raw mode."""
    return ansible_runner.run(
        private_data_dir=str(data_dir),
        project_dir=str(PLAYBOOK_DIR),
        playbook=request.playbook,
        inventory=list(request.sources),
        limit=",".join(request.hosts),
        extravars={
            **enforced_extravars(home.known_hosts),
            "posture_pins": {k: dict(v) for k, v in request.pins.items()},
        },
        envvars=run_envvars(home.known_hosts, managed_cfg, ansible_env(home)),
        settings={"job_timeout": request.job_timeout, "idle_timeout": request.idle_timeout},
        quiet=True,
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
