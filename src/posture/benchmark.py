"""The `config` layer of `posture scan`: OpenSCAP benchmark verdicts (plan §6.1).

collect_openscap.yml evaluates, on each selected host, the first profile from
`benchmarks.profiles` that the host's own SCAP Security Guide content offers for exactly its
distribution and version (same selection, scope pin, ledger and run record as the other layers),
writing nothing on the host. Failed rules become findings from the scanner `openscap` (the
profile is the rule's `ruleset`), with titles, severities and CIS/NIST references from the content,
indexed once per content version under state/benchmarks/<sha256>-v<INDEX_VERSION>.json. A complete
run under another profile retires findings that profile does not evaluate: posture tracks what the
configured benchmark measures.

Coverage is complete only when the evaluation ran as root (root identity, or `sudo -n` allowed
for exactly this command) and every rule could be judged: unprivileged checks that read
root-only files fail falsely (seen live: 2 of 8 failures on Rocky 9), so those findings are
recorded with low confidence and nothing is retired. The row says which sudoers line would fix it.

A host without matching content is not run, with the reason: distribution packages often lag
(Debian 12 ships content for Debian 10 and 11 only); pushing posture's pinned SSG release is a
follow-up (plan §22.8).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.scanners import benchmark
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch
from src.posture.setup.files import atomic_write

PLAYBOOK = "collect_openscap.yml"
SCANNER = "openscap"
OSCAP = "/usr/bin/oscap"
COLLECT_TIMEOUT = 480  # under the run's idle timeout (600 s); `timeout` on the host stops oscap 60 s sooner
INDEX_VERSION = 1  # part of the cache key: a parser change re-indexes
DATASTREAM_PATH = re.compile(r"/usr/share/xml/scap/ssg/content/ssg-[a-z0-9]{1,40}-ds\.xml")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_RC = {1: "an error (content or profile that does not fit this system?)", 124: "timed out"}
# Ansible distribution -> SSG datastream names for exactly that release ({major}, {version}: 24.04 -> 2404)
DATASTREAMS = {
    "Rocky": ["ssg-rl{major}-ds.xml"],
    "AlmaLinux": ["ssg-almalinux{major}-ds.xml"],
    "RedHat": ["ssg-rhel{major}-ds.xml"],
    "CentOS": ["ssg-cs{major}-ds.xml", "ssg-centos{major}-ds.xml"],
    "OracleLinux": ["ssg-ol{major}-ds.xml"],
    "Fedora": ["ssg-fedora-ds.xml"],
    "Debian": ["ssg-debian{major}-ds.xml"],
    "Ubuntu": ["ssg-ubuntu{version}-ds.xml"],
    "SLES": ["ssg-sle{major}-ds.xml"],
    "Amazon": ["ssg-al{major}-ds.xml"],
}


def index_dir(ctx: ServiceContext) -> Path:
    return ctx.home.state_dir / "benchmarks"


def _cached(ctx: ServiceContext, sha256: str) -> Path:
    return index_dir(ctx) / f"{sha256}-v{INDEX_VERSION}.json"


def _known(ctx: ServiceContext) -> list[str]:
    folder, suffix = index_dir(ctx), f"-v{INDEX_VERSION}"
    stems = (p.stem for p in folder.glob(f"*{suffix}.json")) if folder.is_dir() else ()
    return sorted(stem.removesuffix(suffix) for stem in stems if _SHA256.fullmatch(stem.removesuffix(suffix)))


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _index(ctx: ServiceContext, sha256: str, fetched: Path) -> tuple[dict[str, dict[str, Any]], str | None]:
    """The rule index for this content version: cached, or built from the fetched datastream."""
    if not _SHA256.fullmatch(sha256):
        return {}, "the host reported no usable datastream checksum: titles and severities unknown"
    cached = _cached(ctx, sha256)
    if cached.is_file():
        try:
            return json.loads(cached.read_text()), None
        except (OSError, ValueError) as exc:
            return {}, f"rule index unreadable ({type(exc).__name__}): titles and severities unknown"
    if not fetched.is_file():
        return {}, "datastream not fetched (over the size limit?): titles and severities unknown"
    if fetched.stat().st_size > benchmark.MAX_DATASTREAM_BYTES:
        return {}, "fetched datastream is over the size limit: not indexed"
    if _sha256_of(fetched) != sha256:
        return {}, "fetched datastream does not match the checksum the host reported: not indexed"
    try:
        index = benchmark.index_datastream(fetched)
    except benchmark.BenchmarkError as exc:
        return {}, f"{exc}: titles and severities unknown"
    try:
        ensure_private_dir(index_dir(ctx))
        atomic_write(cached, json.dumps(index, sort_keys=True).encode())
    except OSError as exc:
        return index, f"rule index not cached ({type(exc).__name__}): fetched again next time"
    return index, None


def _row(host: Host, status: str, detail: str | None, counts: dict[str, int] | None = None) -> dict[str, Any]:
    return {"host": host.name, "layer": "config", "status": status, "detail": detail, "findings": counts or {}}


def _msg(outputs: dict[str, Any], name: str) -> str:
    return str((outputs.get(name) or {}).get("msg") or "").strip()


def _evaluation(outputs: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """(the evaluation whose verdicts count, whether it ran as root)."""
    if outputs.get("evaluate_unprivileged"):  # sudo listed the command but wanted a password
        return outputs["evaluate_unprivileged"], False
    privileged = _msg(outputs, "uid") == "uid=0" or (outputs.get("sudo") or {}).get("rc") == 0
    return outputs.get("evaluate") or {}, privileged


def _sudoers(profile: str, datastream: str) -> str:
    return f"<scan user> ALL=(root) NOPASSWD: {OSCAP} xccdf eval --progress --profile {profile} {datastream}"


def _not_run(host: Host, status: str, detail: str) -> dict[str, Any]:
    return {"row": _row(host, status, detail), "findings": [], "coverage": None, "scanner": None}


def _precondition(outputs: dict[str, Any], path: str, profile: str) -> tuple[str, str] | None:
    """(status, why) when the host cannot be evaluated, else None."""
    if not DATASTREAM_PATH.fullmatch(path):
        return "not_run", "no SCAP Security Guide content for this distribution and version (scap-security-guide)"
    if "profile" not in outputs:
        return "not_run", f"no OpenSCAP scanner at {OSCAP} (openscap-scanner package)"
    if not profile.startswith(benchmark.PROFILE_PREFIX):
        return "not_run", f"{Path(path).name} offers none of benchmarks.profiles"
    rc = _evaluation(outputs)[0].get("rc")
    if rc not in {0, 2}:  # 0: all passed, 2: some failed; anything else is an error (host output not echoed)
        return (
            "failed",
            f"oscap exited {rc}: {_RC.get(rc, 'see the run artefacts') if isinstance(rc, int) else 'not run'}",
        )
    return None


def _analyse(ctx: ServiceContext, host: Host, outputs: dict[str, Any], collected: Path) -> dict[str, Any]:
    """{row, findings, coverage (None: nothing claimed), scanner} for one host."""
    reported = _msg(outputs, "datastream").split(" ")  # "<path> <sha256> <size>"
    path, sha256 = (reported[0], reported[1]) if len(reported) == 3 else ("", "")
    profile = _msg(outputs, "profile")
    stop = _precondition(outputs, path, profile)
    if stop:
        return _not_run(host, *stop)
    evaluated, privileged = _evaluation(outputs)
    verdicts, other = benchmark.parse_progress(str(evaluated.get("stdout") or ""))
    if not verdicts:
        return _not_run(host, "failed", f"no verdicts in the oscap output ({other} other lines)")
    short = profile.removeprefix(benchmark.PROFILE_PREFIX)
    index, problem = _index(ctx, sha256, collected / host.name / "datastream.xml")
    unjudged = sorted(r for r, v in verdicts.items() if v in benchmark.UNJUDGED)
    found = benchmark.findings(verdicts, index, host.host_id, short, "high" if privileged else "low")
    counts: dict[str, int] = {}
    for result in verdicts.values():
        counts[result] = counts.get(result, 0) + 1
    notes = [f"{short}: " + ", ".join(f"{n} {r}" for r, n in sorted(counts.items()))]
    if not privileged:
        notes.append(f"run without root: failures may be false, nothing retired; allow: {_sudoers(profile, path)}")
    notes += [f"not judged: {', '.join(unjudged[:5])}"] if unjudged else []
    notes += [f"{other} unexpected output lines"] if other else []
    notes += [problem] if problem else []
    complete = privileged and not unjudged and not other and not evaluated.get("truncated")
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "config", "complete": complete}
    return {
        "row": _row(host, "scanned" if complete else "partial", "; ".join(notes), {"config": len(found)}),
        "findings": found,
        "coverage": coverage,
        "scanner": SCANNER,
    }


def _ingest(ctx: ServiceContext, run_id: str, analyses: list[dict[str, Any]], actor: str) -> dict[str, Any]:
    """One batch per scanner (profile)."""
    by_scanner: dict[str, list[dict[str, Any]]] = {}
    for analysis in analyses:
        if analysis["coverage"] is not None:
            by_scanner.setdefault(analysis["scanner"], []).append(analysis)
    ingested = {}
    for scanner, group in sorted(by_scanner.items()):
        batch = {
            "batch_version": 1,
            "run_id": f"{run_id}-{scanner}",
            "scanner": {"name": scanner, "version": "host-installed"},
            "observed_at": ctx.now().isoformat(),
            "coverage": [a["coverage"] for a in group],
            "findings": [f for a in group for f in a["findings"]],
        }
        label = f"posture scan {run_id} ({scanner})"
        try:
            row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), label, actor, sync=False)
            ingested[scanner] = {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
        except PostureError as exc:
            ingested[scanner] = {"status": "failed", "counts": {}, "warning": str(exc)}
    return ingested


def scan_benchmark(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the config layer."""
    extravars = {
        "posture_collect_timeout": COLLECT_TIMEOUT,
        "posture_collect_max_bytes": benchmark.MAX_DATASTREAM_BYTES,
        "posture_collect_oscap_datastreams": DATASTREAMS,
        "posture_collect_oscap_profiles": list(load_posture_config(ctx.home).config.benchmarks.profiles),
        "posture_collect_oscap_known": _known(ctx),
    }
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars)
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    try:
        rows = [{**r.to_dict(), "layer": "config"} for r in outcome.hosts if r.status != "ok"]
        if outcome.status == "scope_violation" or outcome.unexpected_hosts:
            note = "the run touched hosts outside the selection: nothing it collected is used"
            return outcome.summary(), note, rows, {}
        reached = {r.host for r in outcome.hosts if r.status == "ok"}
        analyses = [_analyse(ctx, h, outcome.outputs.get(h.name, {}), collected) for h in hosts if h.name in reached]
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    rows += [a["row"] for a in analyses]
    return outcome.summary(), warning, rows, _ingest(ctx, outcome.run_id, analyses, actor)
