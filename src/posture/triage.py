"""The `triage` layer of `posture scan`: in seconds per host, read-only, what an attacker
changes first. Run it first when hosts may be compromised (`posture scan all --layer triage
--layer integrity`), then the full layers.

collect_triage.yml (scan identity) reads accounts, groups, authorized SSH keys, sudo rules, cron,
sshd's settings, file capabilities and listening sockets; src/posture/scanners/triage.py turns them
into findings (scanner `posture-triage`): IR leads in the integrity layer, what is there now in the
triage layer (so a new key or socket shows as new), sshd weaknesses in the hardening layer.

Coverage is complete only when every collector ran, nothing was cut and nothing was unreadable:
then a key removed or a socket closed retires its finding. A scan identity that cannot read
root's home or the sudoers files (the usual unprivileged one) makes the host partial, and says so.
"""

from __future__ import annotations

import json
import math
import multiprocessing
import os
import posixpath
import re
import secrets
import signal
import sys
import time
import warnings
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import privilege, triage
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "collect_triage.yml"
LAYERS = (triage.INTEGRITY, triage.TRIAGE, triage.HARDENING)
_DENIED = re.compile(r"Permission denied")
_FILE_SETS = ("keys", "authkeys", "sudo", "cron", "sshd", "sockets", "apt_pref", "rsyncd", "redis", "pg_hba")
# One host's judgement runs in its own process, within these bounds, so no host's files can stall
# or exhaust the controller, whatever they hold. A real host takes about a tenth of a second.
JUDGE_CPU_SECONDS = 5.0  # processor time (a busy controller does not fail a real host), for any host,
JUDGE_CPU_PER_MIB = 2.0  # plus this per MiB of its largest output: realistic files cost at most 0.7 s
JUDGE_WALL_SECONDS = 30.0  # at least, or three times the processor time: a child that waits (it never should)
JUDGE_MEMORY = 512 * 1024 * 1024  # bytes the judgement may add to the process


# each check family is its own scanner, so one family the scan identity cannot read (root's home,
# sudoers) leaves the others complete: a removed cron job is fixed even when the keys are unreadable
FAMILIES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "accounts": (("passwd", "group"), (triage.INTEGRITY, triage.TRIAGE)),
    # weak or empty password hashes, named: needs /etc/shadow (a root-level scan), passwd for the shell
    "passwords": (("shadow", "passwd"), (triage.INTEGRITY,)),
    "keys": (("keys", "authkeys", "sshd"), (triage.INTEGRITY, triage.TRIAGE)),
    # every route to root (scanners/privilege.py): the rules, and the admin groups they name
    "sudo": (("sudo", "sudo_policy", "passwd", "group"), (triage.INTEGRITY, triage.TRIAGE)),
    "cron": (("cron",), (triage.INTEGRITY,)),
    # packages held or pinned back from their updates (apt): a hardening weakness
    "updates": (("apt_hold", "dpkg_hold", "apt_pref"), (triage.HARDENING,)),
    # network daemons configured for unauthenticated access (rsync, redis, PostgreSQL), judged from their
    # config files, and services moved off the user their package runs them as
    "services": (("rsyncd", "redis", "pg_hba"), (triage.INTEGRITY,)),
    "caps": (("caps",), (triage.INTEGRITY,)),
    "sockets": (("sockets",), (triage.TRIAGE,)),
    "sshd": (("sshd",), (triage.HARDENING,)),
}


def scanner(family: str) -> str:
    return f"{triage.SCANNER}-{family}"


def _row(host: Host, status: str, detail: str | None, counts: dict[str, int] | None = None) -> dict[str, Any]:
    return {"host": host.name, "layer": "triage", "status": status, "detail": detail, "findings": counts or {}}


_ABSENT = re.compile(r"^find: [‘']([^’']*)[’']: No such file or directory$")  # a listed path that is not there


def _unsearched_homes(passwd: str) -> list[str]:
    """Homes of user id 0 accounts collect_triage.yml cannot search: `/` itself, or a path with
    whitespace (the playbook passes only plain absolute paths to find)."""
    homes = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2] == "0" and parts[5] != "/root":
            home = parts[5]
            if home == "/" or not re.fullmatch(r"/\S*", home):
                homes.append(triage._text(home, 80) or "(empty)")
    return homes


def _reported_absent(outputs: dict[str, Any], name: str, path: str) -> bool:
    """Whether the collector reported `path` missing (`find: '<path>': No such file or directory`):
    only that means absent; a path that is there but not a regular file is listed nowhere."""
    stderr = str((outputs.get(name) or {}).get("stderr") or "").splitlines()
    return any((match := _ABSENT.match(line.strip())) is not None and match[1] == path for line in stderr)


def _output_gap(family: str, name: str, result: dict[str, Any], listed: dict[str, list], marker: str) -> str | None:
    """Why the collector's `name` output leaves this family incomplete on this host, or None."""
    if result.get("truncated"):
        return f"{family}: output was cut"
    stderr = [line for line in str(result.get("stderr") or "").splitlines() if line.strip()]
    if family == "caps" and result.get("rc") not in (0, 1) and not result.get("stdout"):
        return "caps: getcap is not available on the host"
    if result.get("rc") not in ((0,) if name in ("passwd", "group", "shadow") else (0, 1)):
        return (
            f"{family}: could not be read"
            if name != "shadow"
            else ("passwords: /etc/shadow is not readable (a root-level scan reads password hashes)")
        )
    problems = [line for line in stderr if not _ABSENT.match(line)]
    if problems:
        why = "some files are not readable by the scan identity" if _DENIED.search(" ".join(problems)) else (
            " ".join(problems[0].split())[:120])  # fmt: skip
        return f"{family}: {why}"
    if any(lines is None for _p, _u, _m, lines in listed.get(name, [])):
        return f"{family}: some files could not be read"
    if name in _FILE_SETS and triage.stray(str(result.get("stdout") or ""), marker):
        return f"{family}: output that matches no file (a file name with a line break?)"
    return None


def _keys_gap(outputs: dict[str, Any], listed: dict[str, list], sshd: Any) -> str | None:
    passwd = outputs.get("passwd") or {}
    if passwd.get("rc") != 0 or passwd.get("truncated"):
        return "keys: the account list was not complete"
    skipped = _unsearched_homes(str(passwd.get("stdout") or ""))
    if skipped:
        return f"keys: the home of a user id 0 account was not searched ({skipped[0]})"
    return triage.keys_gap(listed.get("sshd", []), sshd)


def _joined_files(listed: list[tuple[str, str, str, list[str] | None]]) -> str:
    """One text per collected file, each kept as its own block (blank-line separated) so a stanza in
    one file (an apt preference, an rsync module) cannot merge into the next file's first stanza."""
    return "\n\n".join("\n".join(lines or []) for _p, _u, _m, lines in listed)


def _gap(
    family: str, outputs: dict[str, Any], listed: dict[str, list], marker: str = "", sshd: Any = None
) -> str | None:
    """Why this family cannot claim complete coverage on this host, or None. Any error output
    (other than a listed path that does not exist) and any file that could not be read is a gap."""
    for name in FAMILIES[family][0]:
        gap = _output_gap(family, name, outputs.get(name) or {}, listed, marker)
        if gap is not None:
            return gap
    if family == "cron" and triage.overlong(listed.get("cron", [])):
        return "cron: a line too long to analyse"
    if family == "passwords":  # getent shadow can exit 0 yet return nothing useful to a non-root scan
        return triage.passwords_gap(str((outputs.get("shadow") or {}).get("stdout") or ""),
                                    str((outputs.get("passwd") or {}).get("stdout") or ""))  # fmt: skip
    if family == "keys":
        return _keys_gap(outputs, listed, sshd)
    if family == "sshd":
        gaps = triage.sshd_gaps(listed.get("sshd", []), sshd)
        return f"sshd: {gaps[0]}" if gaps else None
    if family == "services":  # a daemon reading a config the collector did not read is a gap
        collected = {posixpath.normpath(p) for p, *_ in listed.get("rsyncd", [])}
        rsync = triage.rsync_config_gap(str((outputs.get("rsyncd_proc") or {}).get("stdout") or ""), collected)
        pg = triage.pg_hba_gap(listed.get("pg_hba", []))
        return rsync or (f"services: {pg}" if pg else None)
    if family == "sudo":
        text = {name: str((outputs.get(name) or {}).get("stdout") or "") for name in ("sudo_policy", "passwd", "group")}
        why = privilege.partial(listed.get("sudo", []), text["sudo_policy"], text["passwd"], text["group"])
        return f"sudo: {why}" if why else None
    return None


def _judge(
    host: Host, outputs: dict[str, Any], marker: str, own: dict[str, str] | None = None
) -> tuple[dict[str, Any], dict[str, tuple[list, str | None]]]:
    """(row, {family: (findings, gap or None)})."""
    text = {name: str((outputs.get(name) or {}).get("stdout") or "") for name in outputs}
    if not text.get("passwd"):
        return _row(host, "failed", "the account list could not be read"), {}
    listed = {name: triage.files(text.get(name, ""), marker) for name in _FILE_SETS}
    hid = host.host_id
    sshd = triage.read_sshd(listed["sshd"], etc_absent=_reported_absent(outputs, "sshd", "/etc/ssh/sshd_config"))
    sshd_partial = _gap("sshd", outputs, listed, marker, sshd) is not None  # no defaults on a partial read
    akf_abs = [a for key, args in (sshd.keys if sshd else []) if key == "authorizedkeysfile"
               for a in args if a.startswith("/")]  # fmt: skip
    redis_files = {posixpath.normpath(p): lines or [] for p, _uid, _mode, lines in listed["redis"]}
    redis_found, redis_gap = triage.redis_no_auth(hid, triage.redis_procs(text.get("redis_proc", "")), redis_files)
    found = {"accounts": triage.accounts(hid, text["passwd"]),
             "passwords": triage.passwords(hid, text.get("shadow", ""), text["passwd"]),
             "keys": triage.keys(hid, listed["keys"], text["passwd"])
                     + triage.extra_keys(hid, listed["authkeys"], text["passwd"], akf_abs),
             "sudo": privilege.findings(hid, listed["sudo"], text["passwd"], text.get("group", ""), own, text.get("sudo_policy", "")),
             "cron": triage.cron(hid, listed["cron"]), "caps": triage.capabilities(hid, text.get("caps", "")),
             "updates": triage.update_blocked(hid, text.get("apt_hold", ""), text.get("dpkg_hold", ""),
                                              _joined_files(listed["apt_pref"])),
             "services": triage.rsync_anonymous(hid, _joined_files(listed["rsyncd"])) + redis_found
                         + triage.pg_hba_trust(hid, listed["pg_hba"])
                         + triage.service_users_found(hid, text.get("unit_users", "")),
             "sockets": triage.listening(hid, listed["sockets"]), "sshd": triage.sshd(hid, listed["sshd"], partial=sshd_partial, config=sshd)}  # fmt: skip
    families = {}
    for family, items in found.items():
        gap = _gap(family, outputs, listed, marker, sshd) or (
            f"services: {redis_gap}" if family == "services" and redis_gap else None
        )
        kept = items
        if len(items) > triage.MAX_ITEMS:
            kept, gap = triage.most_severe(items), gap or f"{family}: too many items, the most severe kept"
        families[family] = (kept, gap)
    every = [f for items, _ in families.values() for f in items]
    counts = {layer: sum(1 for f in every if f["layer"] == layer) for layer in LAYERS}
    gaps = [gap for _, gap in families.values() if gap]
    note = f"; partial: {'; '.join(gaps)}" if gaps else ""
    detail = (f"{counts[triage.INTEGRITY]} leads, {counts[triage.TRIAGE]} observations, "
              f"{counts[triage.HARDENING]} sshd weaknesses{note}")  # fmt: skip
    return _row(host, "partial" if gaps else "scanned", detail, {k: v for k, v in counts.items() if v}), families


def _unjudged(host: Host, why: str) -> tuple[dict[str, Any], dict]:
    return _row(host, "failed", f"its collected output was not judged: {why}"), {}


def _cap(kind: int, soft: int, hard: int) -> None:
    """Lower one resource limit of this process, never above what it already allows."""
    import resource

    old_soft, old_hard = resource.getrlimit(kind)
    hard = hard if old_hard == resource.RLIM_INFINITY else min(hard, old_hard)
    soft = min(soft, hard) if old_soft == resource.RLIM_INFINITY else min(soft, hard, old_soft)
    resource.setrlimit(kind, (soft, hard))


def _limit_child(memory: int, cpu_seconds: int) -> None:
    """This (forked) process's own bounds, on Linux: processor time (SIGKILL at the limit, for a
    child whose parent died), and address space at its size now plus `memory` bytes."""
    try:
        import resource

        _cap(resource.RLIMIT_CPU, cpu_seconds, cpu_seconds)
        with open("/proc/self/statm", encoding="ascii") as handle:
            size = int(handle.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
        _cap(resource.RLIMIT_AS, size + memory, size + memory)
    except (ImportError, OSError, ValueError):
        pass  # no resource module or no /proc (not Linux): the parent's limits still hold


def _budget(outputs: dict[str, Any]) -> float:
    """Processor seconds one host's judgement may use: JUDGE_CPU_SECONDS, and JUDGE_CPU_PER_MIB
    for each MiB of its largest output (reading is linear for real files; crafted ones are not).
    The largest, not the sum: at the 8 MiB collection cap a host gets at most 21 s, however many
    collectors it pads."""
    largest = max((len(str((result or {}).get("stdout") or "")) for result in outputs.values()), default=0)
    return JUDGE_CPU_SECONDS + JUDGE_CPU_PER_MIB * largest / (1 << 20)


def _judge_child(conn: Any, host: Host, outputs: dict[str, Any], marker: str, cpu: float, own: Any = None) -> None:
    """In the forked child: no output of its own (a buffer copied from the parent is never
    flushed twice), its bounds, the judgement, then the result or the error's type sent back."""
    sys.stdout = sys.stderr = open(os.devnull, "w")
    try:
        _limit_child(JUDGE_MEMORY, math.ceil(cpu * 2))
        result: tuple[str, Any] = ("ok", _judge(host, outputs, marker, own))
    except BaseException as exc:  # noqa: BLE001 - MemoryError and the rest: the parent reports the type
        result = ("error", type(exc).__name__)
    try:
        conn.send(result)  # pickled before anything is written: a failure here leaves the pipe clean
    except BaseException as exc:  # noqa: BLE001 - a result too large to send under the cap
        conn.send(("error", type(exc).__name__))
    finally:
        conn.close()


def _start_child(host: Host, outputs: dict[str, Any], marker: str, cpu: float, own: Any = None) -> tuple[Any, Any]:
    """(the forked child judging this host, the end of the pipe its result arrives on)."""
    context = multiprocessing.get_context("fork")
    receive, send = context.Pipe(duplex=False)
    try:
        with warnings.catch_warnings():  # fork with threads (scan jobs have none): the child only reads strings
            warnings.simplefilter("ignore", DeprecationWarning)
            child = context.Process(target=_judge_child, args=(send, host, outputs, marker, cpu, own), daemon=True)
            child.start()
    except BaseException:
        receive.close()
        raise
    finally:
        send.close()
    return child, receive


def _cpu_seconds(pid: int) -> float:
    """Processor time one of this process's children has used (Linux /proc); 0.0 where it cannot
    be read, where the pid is not our child, or where /proc is not this pid namespace's (its pids
    are other processes'): the child's own processor-time limit then holds."""
    try:
        if os.readlink("/proc/self") != str(os.getpid()):
            return 0.0
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            fields = handle.read().rsplit(")", 1)[1].split()
        if int(fields[1]) != os.getpid():
            return 0.0
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, IndexError, ValueError):
        return 0.0


def _wait(child: Any, receive: Any, cpu: float) -> str | None:
    """None once the child's result is ready (or the child ended), else why it is stopped."""
    wall = max(JUDGE_WALL_SECONDS, 3 * cpu)
    deadline = time.monotonic() + wall
    while not receive.poll(0.05):
        if _cpu_seconds(child.pid) > cpu:
            return (f"reading its files needed more than {cpu:.1f} s of processor time "
                    "(very large or crafted files)")  # fmt: skip
        if time.monotonic() > deadline:
            return f"it did not finish within {wall:.1f} s"
    return None


_SIGNAL_HINTS = {"SIGKILL": "out of memory, or killed", "SIGXCPU": "a processor-time limit"}


def _stopped(exitcode: int | None) -> str:
    if exitcode is not None and exitcode < 0:
        try:
            name = signal.Signals(-exitcode).name
        except ValueError:
            name = f"signal {-exitcode}"
        hint = _SIGNAL_HINTS.get(name)
        return f"judging it was stopped ({name}: {hint})" if hint else f"judging it was stopped ({name})"
    return f"judging it ended without a result (exit code {exitcode})"


class _NoProcess(Exception):
    """No process could be started to judge a host (the controller is out of processes or
    descriptors). Each try leaks the standard library's pipes, so the run starts no more."""


def _judge_guarded(
    host: Host, outputs: dict[str, Any], marker: str, own: Any = None
) -> tuple[dict[str, Any], dict[str, tuple[list, str | None]]]:
    try:
        return _judge(host, outputs, marker, own)
    except Exception as exc:  # noqa: BLE001 - one host's output never stops the run
        return _unjudged(host, f"its files could not be read ({type(exc).__name__})")


def _judge_bounded(
    host: Host, outputs: dict[str, Any], marker: str, own: Any = None
) -> tuple[dict[str, Any], dict[str, tuple[list, str | None]]]:
    """_judge in a forked child, within _budget of processor time, JUDGE_MEMORY more memory and
    a wall limit. A host past a bound, or whose judgement fails, is failed (nothing it collected
    retires a finding) and the run goes on; _NoProcess when no process could be started. Where
    fork is missing, _judge runs here, guarded against errors only."""
    if "fork" not in multiprocessing.get_all_start_methods():
        return _judge_guarded(host, outputs, marker, own)
    cpu = _budget(outputs)
    try:
        child, receive = _start_child(host, outputs, marker, cpu, own)
    except OSError as exc:  # no process or descriptor left on the controller
        raise _NoProcess(type(exc).__name__) from exc
    why, message = None, None
    try:
        why = _wait(child, receive, cpu)
        message = None if why else receive.recv()
    except Exception:  # noqa: BLE001 - EOF (the child ended without a result) or a cut result
        message = None
    finally:
        receive.close()
        if why:
            child.kill()
        child.join(0.5)
        if child.is_alive():
            child.kill()
            child.join(5)
    if why or message is None:
        return _unjudged(host, why or _stopped(child.exitcode))
    status, value = message
    if status == "ok":
        return value
    if value == "MemoryError":
        return _unjudged(
            host, f"reading its files needed more than {JUDGE_MEMORY >> 20} MB (very large or crafted files)"
        )
    return _unjudged(host, f"its files could not be read ({value})")


def _ingest(ctx: ServiceContext, run_id: str, family: str, findings: list, coverage: list, actor: str) -> dict:
    batch = {"batch_version": 1, "run_id": f"{run_id}-triage-{family}", "scanner": {"name": scanner(family), "version": "1"},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} (triage {family})",
                           actor, sync=False)  # fmt: skip
        return {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    except PostureError as exc:
        return {"status": "failed", "counts": {}, "warning": str(exc)}


def _own_sudo_files(ctx: ServiceContext) -> dict[str, str]:
    """Posture's own scan and patch accounts: rules for them that are exactly what onboarding
    writes are named as posture's own (scanners/privilege.py); anything else is judged as any rule."""
    from src.posture.config.loader import load_posture_config

    settings = load_posture_config(ctx.home).config.onboarding
    return {"scan": settings.scan_user, "patch": settings.patch_user}


def scan_triage(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the triage layer."""
    marker = secrets.token_hex(16)  # file headers carry it: a file cannot fake one
    own = _own_sudo_files(ctx)
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, {"posture_collect_marker": marker})
    rows = [{**r.to_dict(), "layer": "triage"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    batches: dict[str, tuple[list, list]] = {family: ([], []) for family in FAMILIES}
    no_process = None  # once no process could be started, no more are tried this run
    for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
        if no_process is None:
            try:
                row, families = _judge_bounded(host, outcome.outputs.get(host.name, {}), marker, own)
            except _NoProcess as exc:
                no_process = str(exc)
        if no_process is not None:
            row, families = _unjudged(host, f"the controller could not start a process to judge it ({no_process})")
        rows.append(row)
        for family, (items, gap) in families.items():
            batches[family][0].extend(items)
            batches[family][1].extend({"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": layer,
                                       "complete": gap is None} for layer in FAMILIES[family][1])  # fmt: skip
    ingested = {scanner(family): _ingest(ctx, outcome.run_id, family, items, coverage, actor)
                for family, (items, coverage) in batches.items() if coverage}  # fmt: skip
    return outcome.summary(), warning, rows, ingested
