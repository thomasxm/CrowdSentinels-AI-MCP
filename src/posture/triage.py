"""The `triage` layer of `posture scan` (exercise mode): in seconds per host, read-only,
what an attacker changes first. Run it first in an exercise (`posture scan all --layer triage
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
import multiprocessing
import os
import re
import secrets
import sys
import warnings
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import triage
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "collect_triage.yml"
LAYERS = (triage.INTEGRITY, triage.TRIAGE, triage.HARDENING)
_DENIED = re.compile(r"Permission denied")
_FILE_SETS = ("keys", "sudo", "cron", "sshd", "sockets")
# One host's judgement runs in its own process, within these bounds, so no host's files can stall
# or exhaust the controller, whatever they hold. A real host takes about a tenth of a second.
JUDGE_SECONDS = 3.0
JUDGE_MEMORY = 512 * 1024 * 1024  # bytes the judgement may add to the process


# each check family is its own scanner, so one family the scan identity cannot read (root's home,
# sudoers) leaves the others complete: a removed cron job is fixed even when the keys are unreadable
FAMILIES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "accounts": (("passwd", "group"), (triage.INTEGRITY, triage.TRIAGE)),
    "keys": (("keys",), (triage.INTEGRITY, triage.TRIAGE)),
    "sudo": (("sudo",), (triage.INTEGRITY,)),
    "cron": (("cron",), (triage.INTEGRITY,)),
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
        if len(parts) >= 7 and parts[2] == "0" and parts[5] not in ("/root",):
            home = parts[5]
            if home == "/" or not re.fullmatch(r"/\S*", home):
                homes.append(triage._text(home, 80) or "(empty)")
    return homes


def _reported_absent(outputs: dict[str, Any], name: str, path: str) -> bool:
    """Whether the collector reported `path` missing (`find: '<path>': No such file or directory`):
    only that means absent; a path that is there but not a regular file is listed nowhere."""
    stderr = str((outputs.get(name) or {}).get("stderr") or "").splitlines()
    return any((match := _ABSENT.match(line.strip())) is not None and match[1] == path for line in stderr)


def _gap(
    family: str, outputs: dict[str, Any], listed: dict[str, list], marker: str = "", sshd: Any = None
) -> str | None:
    """Why this family cannot claim complete coverage on this host, or None. Any error output
    (other than a listed path that does not exist) and any file that could not be read is a gap."""
    for name in FAMILIES[family][0]:
        result = outputs.get(name) or {}
        if result.get("truncated"):
            return f"{family}: output was cut"
        stderr = [line for line in str(result.get("stderr") or "").splitlines() if line.strip()]
        if family == "caps" and result.get("rc") not in (0, 1) and not result.get("stdout"):
            return "caps: getcap is not available on the host"
        if result.get("rc") not in ((0,) if family == "accounts" else (0, 1)):
            return f"{family}: could not be read"
        problems = [line for line in stderr if not _ABSENT.match(line)]
        if problems:
            why = "some files are not readable by the scan identity" if _DENIED.search(" ".join(problems)) else (
                " ".join(problems[0].split())[:120])  # fmt: skip
            return f"{family}: {why}"
        if any(lines is None for _p, _u, _m, lines in listed.get(name, [])):
            return f"{family}: some files could not be read"
        if name in _FILE_SETS and triage.stray(str(result.get("stdout") or ""), marker):
            return f"{family}: output that matches no file (a file name with a line break?)"
    if family == "cron" and triage.overlong(listed.get("cron", [])):
        return "cron: a line too long to analyse"
    if family == "keys":
        passwd = outputs.get("passwd") or {}
        if passwd.get("rc") != 0 or passwd.get("truncated"):
            return "keys: the account list was not complete"
        skipped = _unsearched_homes(str(passwd.get("stdout") or ""))
        if skipped:
            return f"keys: the home of a user id 0 account was not searched ({skipped[0]})"
        return triage.keys_gap(listed.get("sshd", []), sshd)
    if family == "sshd":
        gaps = triage.sshd_gaps(listed.get("sshd", []), sshd)
        return f"sshd: {gaps[0]}" if gaps else None
    return None


def _judge(
    host: Host, outputs: dict[str, Any], marker: str
) -> tuple[dict[str, Any], dict[str, tuple[list, str | None]]]:
    """(row, {family: (findings, gap or None)})."""
    text = {name: str((outputs.get(name) or {}).get("stdout") or "") for name in outputs}
    if not text.get("passwd"):
        return _row(host, "failed", "the account list could not be read"), {}
    listed = {name: triage.files(text.get(name, ""), marker) for name in _FILE_SETS}
    hid = host.host_id
    sshd = triage.read_sshd(listed["sshd"], etc_absent=_reported_absent(outputs, "sshd", "/etc/ssh/sshd_config"))
    sshd_partial = _gap("sshd", outputs, listed, marker, sshd) is not None  # no defaults on a partial read
    found = {"accounts": triage.accounts(hid, text["passwd"], text.get("group", "")),
             "keys": triage.keys(hid, listed["keys"], text["passwd"]), "sudo": triage.sudo(hid, listed["sudo"]),
             "cron": triage.cron(hid, listed["cron"]), "caps": triage.capabilities(hid, text.get("caps", "")),
             "sockets": triage.listening(hid, listed["sockets"]), "sshd": triage.sshd(hid, listed["sshd"], partial=sshd_partial, config=sshd)}  # fmt: skip
    families = {}
    for family, items in found.items():
        gap = _gap(family, outputs, listed, marker, sshd)
        if len(items) > triage.MAX_ITEMS:
            items, gap = triage.most_severe(items), gap or f"{family}: too many items, the most severe kept"
        families[family] = (items, gap)
    every = [f for items, _ in families.values() for f in items]
    counts = {layer: sum(1 for f in every if f["layer"] == layer) for layer in LAYERS}
    gaps = [gap for _, gap in families.values() if gap]
    note = f"; partial: {'; '.join(gaps)}" if gaps else ""
    detail = (f"{counts[triage.INTEGRITY]} leads, {counts[triage.TRIAGE]} observations, "
              f"{counts[triage.HARDENING]} sshd weaknesses{note}")  # fmt: skip
    return _row(host, "partial" if gaps else "scanned", detail, {k: v for k, v in counts.items() if v}), families


def _unjudged(host: Host, why: str) -> tuple[dict[str, Any], dict]:
    return _row(host, "failed", f"its collected output was not judged: {why}"), {}


def _limit_memory(extra: int) -> None:
    """Cap this process's address space at its size now plus `extra` bytes (Linux)."""
    try:
        import resource

        with open("/proc/self/statm", encoding="ascii") as handle:
            size = int(handle.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
        _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        limit = size + extra if hard == resource.RLIM_INFINITY else min(size + extra, hard)
        resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    except (ImportError, OSError, ValueError):
        pass  # no /proc or no RLIMIT_AS: the time limit still holds


def _judge_child(conn: Any, host: Host, outputs: dict[str, Any], marker: str) -> None:
    """In the forked child: no output of its own (a buffer copied from the parent is never
    flushed twice), the memory cap, the judgement, the result or the error's type sent back."""
    sys.stdout = sys.stderr = open(os.devnull, "w")  # noqa: SIM115 - the child exits with os._exit
    try:
        _limit_memory(JUDGE_MEMORY)
        result: tuple[str, Any] = ("ok", _judge(host, outputs, marker))
    except BaseException as exc:  # noqa: BLE001 - MemoryError and the rest: the parent reports the type
        result = ("error", type(exc).__name__)
    try:
        conn.send(result)
    except BaseException as exc:  # noqa: BLE001 - a result too large to send under the cap
        conn.send(("error", type(exc).__name__))
    finally:
        conn.close()


def _judge_bounded(
    host: Host, outputs: dict[str, Any], marker: str
) -> tuple[dict[str, Any], dict[str, tuple[list, str | None]]]:
    """_judge in a forked child, bounded by JUDGE_SECONDS and JUDGE_MEMORY. A host past either
    bound, or whose judgement fails, is failed (nothing it collected retires a finding) and the
    run goes on. Where fork is missing, _judge runs here, guarded against errors only."""
    if "fork" not in multiprocessing.get_all_start_methods():
        try:
            return _judge(host, outputs, marker)
        except Exception as exc:  # noqa: BLE001 - one host's output never stops the run
            return _unjudged(host, f"it could not be read ({type(exc).__name__})")
    context = multiprocessing.get_context("fork")
    receive, send = context.Pipe(duplex=False)
    with warnings.catch_warnings():  # fork with threads (the MCP server): the child only reads strings
        warnings.simplefilter("ignore", DeprecationWarning)
        child = context.Process(target=_judge_child, args=(send, host, outputs, marker), daemon=True)
        child.start()
    send.close()
    try:
        if not receive.poll(JUDGE_SECONDS):
            return _unjudged(host, f"it took longer than {JUDGE_SECONDS:g} s (only crafted files do)")
        status, value = receive.recv()
    except (EOFError, OSError):
        return _unjudged(host, f"judging it was stopped (more than {JUDGE_MEMORY >> 20} MB?)")
    finally:
        receive.close()
        child.kill()
        child.join(5)
    if status != "ok":
        reason = f"it needed more than {JUDGE_MEMORY >> 20} MB" if value == "MemoryError" else "it could not be read"
        return _unjudged(host, f"{reason} ({value})")
    return value


def _ingest(ctx: ServiceContext, run_id: str, family: str, findings: list, coverage: list, actor: str) -> dict:
    batch = {"batch_version": 1, "run_id": f"{run_id}-triage-{family}", "scanner": {"name": scanner(family), "version": "1"},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} (triage {family})",
                           actor, sync=False)  # fmt: skip
        return {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    except PostureError as exc:
        return {"status": "failed", "counts": {}, "warning": str(exc)}


def scan_triage(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the triage layer."""
    marker = secrets.token_hex(16)  # file headers carry it: a file cannot fake one
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, {"posture_collect_marker": marker})
    rows = [{**r.to_dict(), "layer": "triage"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    batches: dict[str, tuple[list, list]] = {family: ([], []) for family in FAMILIES}
    for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
        row, families = _judge_bounded(host, outcome.outputs.get(host.name, {}), marker)
        rows.append(row)
        for family, (items, gap) in families.items():
            batches[family][0].extend(items)
            batches[family][1].extend({"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": layer,
                                       "complete": gap is None} for layer in FAMILIES[family][1])  # fmt: skip
    ingested = {scanner(family): _ingest(ctx, outcome.run_id, family, items, coverage, actor)
                for family, (items, coverage) in batches.items() if coverage}  # fmt: skip
    return outcome.summary(), warning, rows, ingested
