"""checksec on the controller (plan §6.3) over binaries collect_checksec.yml fetched.

checksec 3.x (posture's pinned binary) parses each ELF file's headers; nothing fetched is ever
run. It runs with a minimal environment and a timeout over a private directory of numbered files;
the host's manifest (`<index>|setid|service|<size>|<path>`) maps numbers back to paths. Findings,
per binary and missing mitigation (rule `checksec.<check>:<path>`):

- NX disabled: high for setuid/setgid files, medium otherwise;
- no PIE, no RELRO, no stack canary: medium for setuid/setgid files, low otherwise;
- RPATH/RUNPATH that could load a library someone other than root placed (a relative or $ORIGIN
  entry, anything outside /usr/lib*, /usr/libexec, /lib*): low.
Files checksec could not read as ELF (scripts, data) are skipped, never findings.
"""

from __future__ import annotations

import json
import re
import resource
import subprocess
from pathlib import Path
from typing import Any

LAYER = "hardening"
TIMEOUT = 300
MAX_OUTPUT_BYTES = 32 << 20
MEMORY_LIMIT = 2 << 30  # RLIMIT_DATA: checksec is a Go program, whose address-space reservations RLIMIT_AS breaks
_PATH = re.compile(r"/[A-Za-z0-9._+/-]{1,400}")
_EXEC_PATH = re.compile(r"path=(/[A-Za-z0-9._+/-]{1,400})")
_DOTS = re.compile(r"/[.][.]?(/|$)")
# check key -> (value meaning "missing", rule name)
CHECKS = {
    "nx": ("NX disabled", "NX (non-executable stack) disabled"),
    "pie": ("PIE Disabled", "not position independent (no PIE)"),
    "relro": ("No RELRO", "no RELRO"),
    "canary": ("No Canary Found", "no stack canary"),
}
PATH_CHECKS = ("rpath", "runpath")  # values: "No RPATH" or "RPATH [<paths>] ..." (checksec 3.2.0)
# root-owned on every supported distribution: a search path inside them is the distribution's own,
# whether or not the directory exists (only root can create it there)
TRUSTED_LIBRARY_DIRS = ("/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/")
_BRACKETS = re.compile(r"\[([^\]]*)\]")


class ChecksecError(ValueError):
    """checksec could not run, or its output cannot be used."""


def candidates(exec_stdout: str, setid_stdout: str) -> list[str]:
    """What collect_checksec.yml should have fetched, derived here from the raw listings with the
    playbook's own rules: completeness is judged against this, not against the playbook's word."""
    found = _EXEC_PATH.findall(exec_stdout) + [line for line in setid_stdout.splitlines() if _PATH.fullmatch(line)]
    return [path for path in dict.fromkeys(found) if not _DOTS.search(path)]


def manifest(lines: list[str]) -> dict[str, dict[str, Any]]:
    """index -> {path, setid, size} from the `collect: files` messages; malformed lines dropped."""
    found = {}
    for line in lines:
        parts = line.split("|", 3)
        if len(parts) != 4 or not parts[0].isdigit() or parts[1] not in {"setid", "service"} or not parts[2].isdigit():
            continue
        if _PATH.fullmatch(parts[3]) and "/../" not in parts[3] and "/./" not in parts[3]:
            found[parts[0]] = {"path": parts[3], "setid": parts[1] == "setid", "size": int(parts[2])}
    return found


def _limit_memory() -> None:
    resource.setrlimit(resource.RLIMIT_DATA, (MEMORY_LIMIT, MEMORY_LIMIT))


def run_checksec(binary: str, directory: Path, workdir: Path) -> list[dict[str, Any]]:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "LANG": "C.UTF-8", "NO_COLOR": "1"}
    output = workdir / "checksec.json"
    try:
        with output.open("wb") as out:
            done = subprocess.run(  # noqa: S603 - posture's pinned binary, fixed arguments
                [binary, "dir", str(directory), "--output", "json", "--no-banner", "--no-warnings", "--color", "never"],
                stdout=out, stderr=subprocess.DEVNULL, timeout=TIMEOUT, cwd=workdir, env=env, check=False,
                preexec_fn=_limit_memory,
            )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise ChecksecError("checksec did not finish in time") from exc
    if done.returncode != 0:
        raise ChecksecError(f"checksec exited {done.returncode}")
    if output.stat().st_size > MAX_OUTPUT_BYTES:
        raise ChecksecError("checksec output too large")
    try:
        data = json.loads(output.read_text(encoding="utf-8", errors="replace") or "[]")
    except ValueError as exc:
        raise ChecksecError("checksec printed no JSON") from exc
    if not isinstance(data, list):
        raise ChecksecError("checksec JSON is not a list of files")
    return [item for item in data if isinstance(item, dict)]


def risky_search_path(value: str) -> bool:
    """Whether an RPATH/RUNPATH could load a library someone other than root placed: a relative or
    $ORIGIN entry, or anything outside the system's library dirs. checksec's "(nonexistent)" note
    describes the controller's filesystem, not the host's, so it is not used."""
    match = _BRACKETS.search(value)
    entries = [e for e in re.split(r"[:,\s]+", match.group(1)) if e] if match else []
    if not entries:
        return True  # set, but unreadable: report rather than assume
    return any(not entry.startswith("/") or "$" in entry
               or not (entry.rstrip("/") + "/").startswith(TRUSTED_LIBRARY_DIRS) for entry in entries)  # fmt: skip


def _value(checks: dict[str, Any], key: str) -> str:
    entry = checks.get(key)
    return str(entry.get("value") or "") if isinstance(entry, dict) else ""


def findings(host_id: str, results: list[dict[str, Any]], files: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found = []
    for item in results:
        index, checks = Path(str(item.get("name") or "")).name, item.get("checks")
        meta = files.get(index)
        if meta is None or not isinstance(checks, dict) or not _value(checks, "nx"):
            continue  # not one of ours, or not an ELF file checksec could read
        for key, (missing, name) in CHECKS.items():
            if _value(checks, key) == missing:
                worse = key == "nx"
                severity = ("high" if worse else "medium") if meta["setid"] else ("medium" if worse else "low")
                found.append(_finding(host_id, key, name, severity, meta))
        for key in PATH_CHECKS:
            value = _value(checks, key)
            if value and not value.startswith("No ") and risky_search_path(value):
                found.append(_finding(host_id, key, f"{key.upper()} set: {value[:120]}", "low", meta))
    return found


def _finding(host_id: str, key: str, name: str, severity: str, meta: dict[str, Any]) -> dict[str, Any]:
    kind = "setuid/setgid file" if meta["setid"] else "service executable"
    return {
        "host_id": host_id, "layer": LAYER, "confidence": "high",
        "rule": {"id": f"checksec.{key}:{meta['path']}", "name": name, "ruleset": "checksec", "severity": severity},
        "title": f"{meta['path']} ({kind}): {name}"[:300],
    }  # fmt: skip
