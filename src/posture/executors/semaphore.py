"""Running posture playbooks on the organisation's Semaphore UI.

Posture still selects, scope-checks, pins and ledgers every run; Semaphore only runs it, on a
template `posture executor sync` prepared, against a per-run inventory posture writes:

- exactly the admitted hosts, each pinned to the target the scope check admitted, with only the
  non-secret connection settings posture keeps (Host.connect_vars); keys stay in Semaphore's store;
- at group level, posture's own settings, which nothing in that inventory can override: the scope
  pins, the run's inputs, host-key checking with this run's known_hosts lines delivered through
  OpenSSH's KnownHostsCommand (UserKnownHostsFile and GlobalKnownHostsFile /dev/null), and the
  run's identity.

The template's environment selects ansible.posix.jsonl, so the task's output is one JSON event per
line: what a host printed is escaped inside an event and cannot pose as one. The events give the
same RunOutcome the in-process runner returns. Only playbooks that need no file to or from the
controller run here (SUPPORTED); the rest run in-process.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from src.posture.errors import ExecutorError
from src.posture.regular import SAFE_READ, fdopen_regular

SUPPORTED = frozenset({"check_access_posix.yml", "check_access_freebsd.yml", "collect_systemd.yml",
                       "collect_integrity.yml", "collect_health.yml", "collect_freebsd_os.yml",
                       "collect_triage.yml"})  # fmt: skip
TEMPLATE_PREFIX = "posture "
NONE_KEY = "posture-none"  # a key of type none (sync creates it): no become password unless one is configured
RESULT_CALLBACK = "ansible.posix.jsonl"
MAX_REPLY_BYTES = 64 << 20
MAX_TOKEN_BYTES = 4096
_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,1024}={0,2}")  # base64 (Semaphore's tokens), never a header break
FINISHED = {"success", "error", "stopped", "rejected"}
STOP_WAIT_SECONDS = 60  # after a stop, how long to wait for the task to end before its inventory goes
REMOTE_SSH_OPTIONS = ("-F /dev/null", "-C", "-o ControlMaster=no", "-o ControlPath=none", "-o StrictHostKeyChecking=yes",
                      "-o UpdateHostKeys=no", "-o VerifyHostKeyDNS=no", "-o UserKnownHostsFile=/dev/null",
                      "-o GlobalKnownHostsFile=/dev/null", "-o ForwardAgent=no", "-o ForwardX11=no")  # fmt: skip


class SemaphoreError(ExecutorError):
    """Semaphore refused, failed or answered with something posture does not accept."""


def read_token(path: str) -> str:
    """The API token from a regular file only the posture user can read."""
    target = Path(path).expanduser()
    try:
        fd = os.open(target, SAFE_READ)
    except OSError as exc:
        raise SemaphoreError(f"token file {target}: {exc.strerror or exc}") from None
    opened = fdopen_regular(fd)
    if opened is None:
        raise SemaphoreError(f"token file {target} is not a regular file owned by the posture user")
    handle, info = opened
    with handle:
        if info.st_uid != os.geteuid():
            raise SemaphoreError(f"token file {target} is not a regular file owned by the posture user")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise SemaphoreError(f"token file {target} is readable by others: chmod 600 it")
        raw = handle.read(MAX_TOKEN_BYTES + 1)
    token = raw.decode("ascii", errors="replace").strip()
    if len(raw) > MAX_TOKEN_BYTES or not _TOKEN.fullmatch(token):
        raise SemaphoreError(f"token file {target} does not hold a Semaphore API token")
    return token


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


@dataclass(frozen=True)
class Client:
    url: str
    token: str = field(repr=False)
    timeout: int
    ca_cert: str | None = None

    def call(self, method: str, path: str, body: Any = None) -> Any:
        if urlsplit(self.url).scheme not in {"https", "http"}:  # urllib would open file: and ftp: URLs too
            raise SemaphoreError("the Semaphore URL is not an http(s) URL")
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(f"{self.url.rstrip('/')}/api{path}", data=data, method=method,  # noqa: S310 - http(s) only, checked above
                                         headers={"Authorization": f"Bearer {self.token}",
                                                  "Content-Type": "application/json"})  # fmt: skip
        context = ssl.create_default_context(cafile=str(Path(self.ca_cert).expanduser()) if self.ca_cert else None)
        opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=context))
        try:
            with opener.open(request, timeout=self.timeout) as reply:
                raw = reply.read(MAX_REPLY_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = exc.read(2048).decode(errors="replace").strip()
            raise SemaphoreError(f"Semaphore {method} {path}: HTTP {exc.code} {detail[:200]}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise SemaphoreError(f"Semaphore {method} {path}: {getattr(exc, 'reason', exc)}") from None
        if len(raw) > MAX_REPLY_BYTES:
            raise SemaphoreError(f"Semaphore {method} {path}: reply larger than {MAX_REPLY_BYTES} bytes")
        try:
            return json.loads(raw) if raw.strip() else None
        except ValueError:
            raise SemaphoreError(f"Semaphore {method} {path}: not JSON") from None


def client(settings: Any) -> Client:
    if not settings.url or not settings.token_file or not settings.project_id:
        raise SemaphoreError("executor.semaphore needs url, token_file and project_id")
    return Client(settings.url, read_token(settings.token_file), settings.timeout_seconds, settings.ca_cert)


def by_name(api: Client, project: int, kind: str, name: str) -> dict[str, Any]:
    """The project's `kind` (keys, templates, ...) object called `name`; SemaphoreError if none."""
    found = [item for item in api.call("GET", f"/project/{project}/{kind}") or [] if item.get("name") == name]
    if len(found) != 1:
        raise SemaphoreError(f"Semaphore project {project} has {len(found)} {kind} named {name!r}: "
                             "run `crowdsentinel posture executor sync`" if kind == "templates" else
                             f"Semaphore project {project} has {len(found)} {kind} named {name!r}")  # fmt: skip
    return found[0]


def known_hosts_lines(known_hosts: Path, targets: list[tuple[str, int | None]]) -> str:
    """The lines of posture's known_hosts for exactly these targets (hashed entries included)."""
    lines: list[str] = []
    for target, port in targets:
        number = int(str(port)) if str(port).isdigit() else None
        name = target if number in (None, 22) else f"[{target}]:{number}"
        done = subprocess.run(["ssh-keygen", "-F", name, "-f", str(known_hosts)], capture_output=True, text=True,
                              timeout=30, check=False)  # fmt: skip
        found = [line for line in done.stdout.splitlines() if line and not line.startswith("#")]
        if not found:
            raise SemaphoreError(f"{name}: no host key in posture's known_hosts: the run would not be able to "
                                 "check it (posture setup / known_hosts)")  # fmt: skip
        lines = [*lines, *found]
    return "".join(f"{line}\n" for line in dict.fromkeys(lines))


def remote_ssh_args(known_hosts_text: str) -> str:
    """posture's ssh options, the host keys coming only from this run's known_hosts lines."""
    encoded = base64.b64encode(known_hosts_text.encode()).decode()  # no '%' for ssh to expand
    command = f"KnownHostsCommand=/bin/sh -c 'echo {encoded} | base64 -d'"
    return " ".join([*REMOTE_SSH_OPTIONS, "-o", shlex.quote(command)])


def inventory_document(request: Any, hosts: dict[str, Any], group_vars: dict[str, Any]) -> str:
    """The per-run inventory: the admitted hosts pinned, posture's settings at group level."""
    entries = {}
    for name in request.hosts:
        host = hosts[name]
        pin = request.pins[name]
        entries[name] = {
            **dict(host.connect_vars),
            "ansible_host": pin["target"],
            "ansible_connection": pin["connection"],
        }
    return json.dumps({"all": {"hosts": entries, "vars": group_vars}}, sort_keys=True)


def _status(stats: dict[str, Any]) -> str:
    if stats.get("unreachable"):
        return "unreachable"
    if stats.get("failures"):
        return "failed"
    return "ok" if stats.get("ok") or stats.get("changed") else "skipped"


def outcome_from_events(request: Any, lines: list[str], task_status: str) -> Any:
    """RunOutcome from the task's JSONL output (non-JSON lines are Semaphore's own)."""
    from src.posture.executors.runner import MAX_DETAIL_CHARS, OUTPUT_PREFIX, HostResult, RunOutcome, _message, _output

    outputs: dict[str, dict[str, Any]] = {}
    details: dict[str, str] = {}
    stats: dict[str, Any] = {}
    seen: set[str] = set()
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        raw_task, raw_hosts = event.get("task"), event.get("hosts")
        kind, task = event.get("_event"), raw_task if isinstance(raw_task, dict) else {}
        if kind == "v2_playbook_on_stats" and isinstance(event.get("stats"), dict):
            stats = event["stats"]
            seen |= {str(h) for h in stats}
        results = raw_hosts if isinstance(raw_hosts, dict) else {}
        seen |= {str(h) for h in results}
        name = str(task.get("name") or "")
        for host, res in results.items():
            if not isinstance(res, dict) or host not in request.hosts:
                continue
            if kind in ("v2_runner_on_ok", "v2_runner_on_failed") and name.startswith(OUTPUT_PREFIX):
                outputs.setdefault(host, {})[name[len(OUTPUT_PREFIX) :]] = _output(res)
            if kind in ("v2_runner_on_failed", "v2_runner_on_unreachable"):  # as the in-process runner words it
                details.setdefault(host, " ".join(str(_message(res) or kind).split())[:MAX_DETAIL_CHARS])
    hosts = tuple(
        HostResult(h, _status(stats[h]) if isinstance(stats.get(h), dict) else "not_run", details.get(h))
        for h in request.hosts
    )
    status = {"success": "successful", "stopped": "canceled"}.get(task_status, "failed")
    if status == "successful" and not stats:  # no summary: nothing says any host ran
        status = "failed"
    return RunOutcome(run_id=request.run_id, playbook=request.playbook, status=status,
                      rc=0 if task_status == "success" else 2, hosts=hosts,
                      unexpected_hosts=tuple(sorted(seen - set(request.hosts))), outputs=outputs)  # fmt: skip


def group_vars(request: Any, known_hosts_text: str) -> dict[str, Any]:
    from src.posture.executors.runner import INPUT_PREFIXES, _identity_extravars

    return {
        **{k: v for k, v in request.extravars.items() if k.startswith(INPUT_PREFIXES)},
        "ansible_host_key_checking": True, "ansible_ssh_host_key_checking": True,
        "ansible_ssh_args": remote_ssh_args(known_hosts_text), "ansible_ssh_common_args": "",
        "ansible_ssh_extra_args": "", "ansible_scp_extra_args": "", "ansible_sftp_extra_args": "",
        "ansible_ssh_use_tty": False, "ansible_ssh_executable": "ssh",
        "ansible_pipelining": request.pipelining, "ansible_ssh_pipelining": request.pipelining,
        **_identity_extravars(request.identity),
        "posture_pins": {k: dict(v) for k, v in request.pins.items()},
    }  # fmt: skip


def run_playbook(request: Any, home: Any, settings: Any, hosts: dict[str, Any]) -> Any:
    """Run `request` on Semaphore; the same RunOutcome the in-process runner returns."""
    from src.posture.executors.runner import _validate

    _validate(request)  # the in-process runner's rules: run id, identity <-> playbook, one pin per host
    if request.playbook not in SUPPORTED or request.inputs:
        raise SemaphoreError(f"{request.playbook} needs files to or from the controller: it runs in-process")
    api, project = client(settings), settings.project_id
    template = by_name(api, project, "templates", TEMPLATE_PREFIX + request.playbook)
    ssh_key = by_name(api, project, "keys", settings.ssh_key)
    become = by_name(api, project, "keys", settings.become_key or NONE_KEY)  # Semaphore takes no ssh key here
    targets = [(request.pins[h]["target"], dict(hosts[h].connect_vars).get("ansible_port")) for h in request.hosts]
    document = inventory_document(request, hosts, group_vars(request, known_hosts_lines(home.known_hosts, targets)))
    body = {"name": f"posture-run-{request.run_id}", "project_id": project, "inventory": document,
            "type": "static-yaml", "ssh_key_id": ssh_key["id"], "become_key_id": become["id"]}  # fmt: skip
    inventory = api.call("POST", f"/project/{project}/inventory", body)
    try:
        _refuse_drift(api, settings, template, inventory["id"], body)  # last, so the task starts on what was checked
        return _run_task(api, project, template, inventory, request, settings)
    finally:
        try:
            api.call("DELETE", f"/project/{project}/inventory/{inventory['id']}")
        except SemaphoreError:
            pass  # a leftover inventory names hosts but holds no secret; the next sync reports it


def _refuse_drift(api: Client, settings: Any, template: dict, inventory_id: int, body: dict[str, Any]) -> None:
    """Refuse the run when the project is not as posture's sync left it, or the run's own
    inventory is not what posture just wrote: never run anything else with the organisation's key."""
    from src.posture.executors.semaphore_sync import drift, run_inventory_drift

    changed = drift(api, settings, template) + run_inventory_drift(api, settings.project_id, inventory_id, body)
    if changed:
        raise SemaphoreError("the Semaphore project is not as posture's sync left it (" + "; ".join(changed)[:400]
                             + "): review it, then run `crowdsentinel posture executor sync`")  # fmt: skip


def _run_task(api: Client, project: int, template: dict, inventory: dict, request: Any, settings: Any) -> Any:
    task = api.call("POST", f"/project/{project}/tasks", {
        "template_id": template["id"], "inventory_id": inventory["id"], "limit": ",".join(request.hosts)})  # fmt: skip
    deadline = time.monotonic() + request.job_timeout
    status = str(task.get("status") or "")
    try:
        while status not in FINISHED:
            if time.monotonic() > deadline:
                raise SemaphoreError(f"Semaphore task {task['id']} ran longer than {request.job_timeout}s: stopped")
            time.sleep(settings.poll_seconds)
            status = str(api.call("GET", f"/project/{project}/tasks/{task['id']}").get("status") or "")
    except BaseException:  # a timeout, a failed poll, an interruption: the task never runs on unwatched
        _stop(api, project, task["id"], settings)
        raise
    lines = [str(item.get("output") or "") for item in api.call("GET", f"/project/{project}/tasks/{task['id']}/output") or []
             if isinstance(item, dict)]  # fmt: skip
    return outcome_from_events(request, lines, status)


def _stop(api: Client, project: int, task_id: int, settings: Any) -> None:
    """Stop a task and wait (a bounded while) until Semaphore says it ended. Never raises."""
    try:
        api.call("POST", f"/project/{project}/tasks/{task_id}/stop", {"force": True})
        ends = time.monotonic() + STOP_WAIT_SECONDS
        while time.monotonic() < ends:
            if str(api.call("GET", f"/project/{project}/tasks/{task_id}").get("status") or "") in FINISHED:
                return
            time.sleep(settings.poll_seconds)
    except Exception:  # noqa: BLE001 - the run's own error is the one to report
        return
