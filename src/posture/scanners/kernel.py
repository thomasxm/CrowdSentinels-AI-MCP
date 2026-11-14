"""kernel-hardening-checker on the controller (plan §6.3), on what collect_kernel.yml read.

The checker is posture's pinned, hash-verified copy (content pack `kernel-hardening-checker`),
run in a separate interpreter (`-I`, minimal environment, timeout) with the host's files as
input. Its JSON is a list of checks: option, type (kconfig, cmdline, sysctl), reason, decision
(whose recommendation), desired value, result. A result `FAIL: is not found` for a kconfig or sysctl
option means it is absent or unreadable here: never a finding (on a command line that was read, it
is the failure). Other FAILs are findings (layer hardening): sysctl
self-protection settings medium (changeable at run time), everything else low (a kernel build or
boot change, the distribution's decision as much as the host's).
"""

from __future__ import annotations

import json
import re
import resource
import subprocess
import sys
from pathlib import Path
from typing import Any

LAYER = "hardening"
TIMEOUT = 120
MEMORY_LIMIT = 1 << 30  # address space for the checker process
_OPTION = re.compile(r"[A-Za-z0-9_.=/-]{1,128}")
_RUNNER = (
    "import sys; root = sys.argv[1]; sys.path.insert(0, root); "
    "sys.argv = ['kernel-hardening-checker'] + sys.argv[2:]; "
    "from kernel_hardening_checker import main; main()"
)


class KernelCheckError(ValueError):
    """The checker could not run, or its output cannot be used."""


def _limit_memory() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))


def run_checker(
    root: Path, sysctl: Path, kconfig: Path | None, cmdline: Path | None, workdir: Path
) -> list[dict[str, Any]]:
    """Inputs are plain-text files posture wrote (never a host's compressed file: the checker would
    decompress it without a limit). Without a build configuration only the sysctl checks run."""
    args = ["-m", "json"]
    if kconfig is not None:
        args += ["-c", str(kconfig)] + (["-l", str(cmdline)] if cmdline is not None else [])
    args += ["-s", str(sysctl)]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "LANG": "C.UTF-8"}
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, posture's own interpreter
            [sys.executable, "-I", "-c", _RUNNER, str(root), *args],
            capture_output=True, timeout=TIMEOUT, cwd=workdir, env=env, check=False, preexec_fn=_limit_memory,
        )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise KernelCheckError("kernel-hardening-checker did not finish in time") from exc
    if done.returncode != 0:
        reason = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no output"]
        raise KernelCheckError(f"kernel-hardening-checker exited {done.returncode}: {reason[0][:200]}")
    lines = done.stdout.decode(errors="replace").strip().splitlines()
    try:
        checks = json.loads(lines[-1]) if lines else []
    except ValueError as exc:
        raise KernelCheckError("kernel-hardening-checker printed no JSON") from exc
    if not isinstance(checks, list):
        raise KernelCheckError("kernel-hardening-checker JSON is not a list of checks")
    return [c for c in checks if isinstance(c, dict)]


def findings(
    host_id: str, checks: list[dict[str, Any]], cmdline_read: bool = True
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """(failed-check findings, counts: ok / fail / not_found). For a command line that was read,
    an option that "is not found" is the failure itself; for kconfig and sysctl it means the option
    does not exist here or could not be read, which is not evidence either way."""
    found, counts = [], {"ok": 0, "fail": 0, "not_found": 0}
    for check in checks:
        name, kind = str(check.get("option_name") or ""), str(check.get("type") or "")
        result = " ".join(str(check.get("check_result") or "").split())[:120]
        if not _OPTION.fullmatch(name) or kind not in {"kconfig", "cmdline", "sysctl"}:
            continue
        if result.startswith("OK"):
            counts["ok"] += 1
            continue
        if "is not found" in result and not (kind == "cmdline" and cmdline_read):
            counts["not_found"] += 1
            continue
        counts["fail"] += 1
        reason, decision = str(check.get("reason") or "")[:40], str(check.get("decision") or "")[:40]
        severity = "medium" if kind == "sysctl" and reason == "self_protection" else "low"
        desired = " ".join(str(check.get("desired_val") or "").split())[:80]
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "high",
            "rule": {"id": f"khc.{kind}.{name}", "name": f"{kind} {name}", "ruleset": "kernel-hardening-checker",
                     "severity": severity},
            "title": f"{kind} {name}: {result} (recommended {desired}; {decision}, {reason})"[:300],
        })  # fmt: skip
    return found, counts
