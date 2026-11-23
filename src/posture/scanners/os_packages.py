"""OS package vulnerabilities, matched on the controller.

Each host's identity files and package database are fetched read-only (collect_os_packages.yml)
into `<run>/collected/<host>/` at their own paths, which makes a minimal root filesystem. Trivy
(`rootfs`) and Grype (`dir:`) then match it against posture's own databases: the binaries are
the tool store's verified copies, the data is never updated by a scan, and nothing runs on the
host. Trivy also writes the host's CycloneDX SBOM, kept for re-matching without a new login.

Trivy reads the host's files once, to make the SBOM; its report comes from that SBOM (the same
matches as a rootfs scan, checked on Debian 12: 220 = 220). The SBOM is also the inventory gate:
a scan claims complete coverage of a host, which retires findings it no longer reports, only if
an OS was recognised and its package list is not empty. Grype matches the root filesystem itself
(on RPM hosts it also matches through source packages, which it cannot do from Trivy's SBOM).

Both scanners' results become findings batches (src/posture/findings), one per scanner, so the
store correlates them: the same issue reported by both is one finding with two sources, and a
disagreement is visible. Text from scanner databases or hosts (titles, descriptions) is
truncated and stored as untrusted. Scanners run with a minimal environment (`scanner_env`).

Known limit: a scan taken during an rpm transaction can read the database without the
transaction's WAL. rpm checkpoints when the transaction ends, so the next scan is right.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.data.vulndb import scanner_env, tool_env
from src.posture.errors import PostureError
from src.posture.home import PostureHome

LAYER = "os_packages"
SCAN_TIMEOUT = 900
IDENTITY_FILES = (
    "/etc/os-release",
    "/usr/lib/os-release",
    "/etc/debian_version",
    "/etc/lsb-release",
    "/etc/redhat-release",
    "/etc/centos-release",
    "/etc/rocky-release",
    "/etc/almalinux-release",
    "/etc/oracle-release",
    "/etc/fedora-release",
    "/etc/system-release",
    "/etc/alpine-release",
    "/etc/SuSE-release",
    "/etc/photon-release",
)
PACKAGE_DBS = (
    "/var/lib/dpkg/status",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
    "/var/lib/rpm/Packages.db",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/lib/apk/db/installed",
)
COLLECT_PATHS = IDENTITY_FILES + PACKAGE_DBS
COLLECT_MAX_BYTES = 512 * 1024 * 1024  # the largest rpm databases are a few hundred MB
COLLECT_BUDGET_BYTES = 1024 * 1024 * 1024  # per host: one package database and the small identity files
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
OS_PACKAGE_TYPES = ("deb", "rpm", "apk")
_TRIVY_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_GRYPE_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "info"}
# vendor fix status -> fix.state; a vendor saying it will not fix is not the same as "no fix yet"
_TRIVY_STATUS = {
    "fixed": "fixed",
    "affected": "not_fixed",
    "under_investigation": "not_fixed",
    "will_not_fix": "will_not_fix",
    "fix_deferred": "deferred",
    "end_of_life": "end_of_life",
}
_GRYPE_STATE = {"fixed": "fixed", "not-fixed": "not_fixed", "wont-fix": "will_not_fix"}


class ScanError(PostureError, RuntimeError):
    """A scanner could not analyse a host's collected data."""


Runner = Callable[..., Any]


def collected(rootfs: Path) -> tuple[bool, bool]:
    """(an identity file, a package database) are present under `rootfs`."""

    def present(paths: Iterable[str]) -> bool:
        return any((rootfs / path.lstrip("/")).is_file() for path in paths)

    return present(IDENTITY_FILES), present(PACKAGE_DBS)


@dataclass(frozen=True)
class Inventory:
    """What an SBOM says about a host: its OS (None: not recognised) and its OS package count."""

    os: str | None
    packages: int

    @property
    def usable(self) -> bool:
        return self.os is not None and self.packages > 0


def inventory(sbom: bytes) -> Inventory:
    try:
        document = json.loads(sbom)
    except ValueError as exc:
        raise ScanError("the SBOM is not JSON") from exc
    components = document.get("components") if isinstance(document, dict) else None
    components = [c for c in components or [] if isinstance(c, dict)]
    system = next((c for c in components if c.get("type") == "operating-system"), None)
    name = f"{system.get('name', '')} {system.get('version', '')}".strip()[:64] if system else None
    packages = sum(
        1 for c in components if str(c.get("purl", "")).startswith(tuple(f"pkg:{t}/" for t in OS_PACKAGE_TYPES))
    )
    return Inventory(name or None, packages)


def _run(run: Runner, argv: list[str], home: PostureHome, tool: str) -> str:
    result = run(argv, timeout=SCAN_TIMEOUT, env=scanner_env(home, tool), cwd="/")
    if result.returncode != 0 or not result.stdout.strip():
        raise ScanError(f"{tool} failed: {(result.stderr or result.stdout).strip()[-300:]}")
    return result.stdout


def _run_json(run: Runner, argv: list[str], home: PostureHome, tool: str) -> dict[str, Any]:
    try:
        report = json.loads(_run(run, argv, home, tool))
    except ValueError as exc:
        raise ScanError(f"{tool} returned no JSON report") from exc
    if not isinstance(report, dict):
        raise ScanError(f"{tool} returned an unexpected report")
    return report


def trivy_sbom(run: Runner, binary: Path, rootfs: Path, home: PostureHome) -> bytes:
    """The host's OS packages as CycloneDX (no vulnerability data: a pure inventory)."""
    argv = [str(binary), "rootfs", "--skip-db-update", "--offline-scan", "--format", "cyclonedx", "--quiet"]
    argv += ["--pkg-types", "os", "--cache-dir", tool_env(home, "trivy")["TRIVY_CACHE_DIR"], str(rootfs)]
    return _run(run, argv, home, "trivy").encode()


def trivy_sbom_report(run: Runner, binary: Path, sbom: Path, home: PostureHome) -> dict[str, Any]:
    argv = [str(binary), "sbom", "--skip-db-update", "--offline-scan", "--scanners", "vuln", "--format", "json"]
    argv += ["--quiet", "--cache-dir", tool_env(home, "trivy")["TRIVY_CACHE_DIR"], str(sbom)]
    report = _run_json(run, argv, home, "trivy")
    if not (report.get("Metadata") or {}).get("OS"):
        raise ScanError("trivy did not recognise the OS")
    return report


def grype_report(
    run: Runner, binary: Path, target: str, home: PostureHome, sbom_out: Path | None = None
) -> dict[str, Any]:
    """`target`: `dir:<rootfs>` or `sbom:<file>`. `sbom_out`: also write Grype's own CycloneDX
    there (same pass), which re-matches as fully as the files did."""
    outputs = ["-o", "json"] + (["-o", f"cyclonedx-json={sbom_out}"] if sbom_out else [])
    report = _run_json(run, [str(binary), target, *outputs, "-q"], home, "grype")
    if not (report.get("distro") or {}).get("name"):
        raise ScanError("grype did not recognise the OS")  # it would match nothing, which is not "fixed"
    return report


def _text(value: Any, limit: int) -> str | None:
    if not value:
        return None
    return str(value)[:limit]


def _package_type(purl: str | None, fallback: str | None = None) -> str | None:
    if purl and purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0][:32]
    return (fallback or None) and str(fallback)[:32]


def _trivy_score(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    sources = vuln.get("CVSS") or {}
    preferred = [sources.get("nvd")] + [entry for name, entry in sorted(sources.items()) if name != "nvd"]
    for entry in preferred:
        if isinstance(entry, dict) and isinstance(entry.get("V3Score"), int | float):
            vector = str(entry.get("V3Vector") or "")
            return float(entry["V3Score"]), vector[5:8] if vector.startswith("CVSS:") else "3"
    return None, None


Paths = Callable[[Any], tuple[str | None, ...]]


def _package(name: Any, version: Any, kind: str | None, path: str | None, purl: Any = None) -> dict[str, Any]:
    """A finding's package. `purl` (application components only): name and version are taken from
    the package URL, so Trivy and Grype name the component the same way and their findings correlate."""
    if purl is not None:
        from src.posture.scanners.applications import canonical

        name, version = canonical(purl) or (name, version)
    package = {"name": str(name)[:256], "version": str(version)[:256], "type": kind}
    return {**package, "path": path} if path else package


def trivy_observations(
    report: dict[str, Any], host_id: str, layer: str = LAYER, paths: Paths | None = None
) -> list[dict[str, Any]]:
    """`paths`: where each matched component lives (by purl), one observation per location."""
    seen, found = set(), []
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
            for path in paths(purl) if paths else (None,):
                key = (vuln.get("VulnerabilityID"), vuln.get("PkgName"), vuln.get("InstalledVersion"), path)
                if not all(key[:3]) or key in seen or vuln.get("Status") == "not_affected":
                    continue
                seen.add(key)
                found.append(_trivy_observation(vuln, host_id, layer, purl, path))
    return found


def _trivy_observation(vuln: dict[str, Any], host_id: str, layer: str, purl: Any, path: str | None) -> dict[str, Any]:
    score, version = _trivy_score(vuln)
    fixed = _text(vuln.get("FixedVersion"), 256)
    return {
        "host_id": host_id,
        "layer": layer,
        "vulnerability": {
            "id": str(vuln["VulnerabilityID"]),
            "severity": _TRIVY_SEVERITY.get(str(vuln.get("Severity", "")).upper(), "unknown"),
            "score_base": score,
            "score_version": version,
            "classification": _text((vuln.get("CweIDs") or [None])[0], 32),
            "reference": _text(vuln.get("PrimaryURL"), 2048),
            "description": _text(vuln.get("Description"), 4000),
        },
        "package": _package(
            vuln["PkgName"], vuln["InstalledVersion"], _package_type(purl), path, purl if layer != LAYER else None
        ),
        "fix": {
            "available": bool(fixed),
            "version": fixed,
            "state": "fixed" if fixed else _TRIVY_STATUS.get(str(vuln.get("Status")), "unknown"),
        },
        "title": _text(vuln.get("Title"), 300),
        "confidence": "high",
    }


def _grype_score(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    for entry in vuln.get("cvss") or []:
        score = (entry.get("metrics") or {}).get("baseScore") if isinstance(entry, dict) else None
        if isinstance(score, int | float):
            return float(score), _text(entry.get("version"), 16)
    return None, None


def grype_observations(
    report: dict[str, Any],
    host_id: str,
    layer: str = LAYER,
    paths: Paths | None = None,
    identity: Callable[[Any], tuple[str, str] | None] | None = None,
) -> list[dict[str, Any]]:
    """`paths`: as for trivy_observations. In an application layer, an advisory naming one CVE is
    filed under it (see _cve_ids); OS findings keep Grype's own ids. `identity`: the name and
    version the inventory has for a component Grype names by a package URL of its own."""
    matches = [m for m in report.get("matches") or [] if isinstance(m, dict)]
    ids = _cve_ids(matches) if layer != LAYER else {}
    seen, found = set(), []
    for n, match in enumerate(matches):
        vuln, artifact = match.get("vulnerability") or {}, match.get("artifact") or {}
        issue = ids.get(n, vuln.get("id"))
        ref = artifact.get("purl") or {k: artifact.get(k) for k in ("type", "name", "version")}  # no purl: by these
        for path in paths(ref) if paths else (None,):
            key = (issue, artifact.get("name"), artifact.get("version"), path)
            if not all(key[:3]) or key in seen:
                continue
            seen.add(key)
            own = identity(ref) if identity else None
            named = {**artifact, "name": own[0], "version": own[1], "purl": None} if own else artifact
            found.append(_grype_observation({**vuln, "id": issue}, named, host_id, layer, path))
    return found


def _single_cve(match: dict[str, Any]) -> str | None:
    related = {
        str(r.get("id")).upper()
        for r in match.get("relatedVulnerabilities") or []
        if isinstance(r, dict) and _CVE.fullmatch(str(r.get("id", "")).upper())
    }
    return related.pop() if len(related) == 1 else None


def _cve_ids(matches: list[dict[str, Any]]) -> dict[int, str]:
    """Match index -> the CVE Trivy files it under: an advisory (GHSA, a vendor's) that names exactly
    one CVE, when no other id for the same package version does (two advisories, or the CVE itself,
    keep their own ids: no finding or fix version is lost). Copies of the package elsewhere do not
    count: each is its own match with the same ids. The advisory stays the finding's reference."""

    def package(match: dict[str, Any]) -> tuple[Any, Any, Any]:
        artifact = match.get("artifact") or {}
        return artifact.get("purl") or artifact.get("name"), artifact.get("name"), artifact.get("version")

    claims: dict[tuple[str, tuple[Any, Any, Any]], set[str]] = {}
    wanted: dict[int, str] = {}
    for n, match in enumerate(matches):
        primary = str((match.get("vulnerability") or {}).get("id") or "").upper()
        if not primary:
            continue  # no id of its own: skipped as before
        target = primary if primary.startswith("CVE-") else _single_cve(match)
        if target:
            claims.setdefault((target, package(match)), set()).add(primary)
            if target != primary:
                wanted[n] = target
    return {n: cve for n, cve in wanted.items() if len(claims[(cve, package(matches[n]))]) == 1}


def _grype_observation(
    vuln: dict[str, Any], artifact: dict[str, Any], host_id: str, layer: str, path: str | None
) -> dict[str, Any]:
    score, version = _grype_score(vuln)
    fix = vuln.get("fix") or {}
    versions = [str(v) for v in fix.get("versions") or []]
    return {
        "host_id": host_id,
        "layer": layer,
        "vulnerability": {
            "id": str(vuln["id"]),
            "severity": _GRYPE_SEVERITY.get(str(vuln.get("severity", "")).lower(), "unknown"),
            "score_base": score,
            "score_version": version,
            "reference": _text(vuln.get("dataSource"), 2048),
            "description": _text(vuln.get("description"), 4000),
        },
        "package": _package(
            artifact["name"],
            artifact["version"],
            _package_type(artifact.get("purl"), artifact.get("type")),
            path,
            artifact.get("purl") if layer != LAYER else None,
        ),
        "fix": {
            "available": fix.get("state") == "fixed" and bool(versions),
            "version": _text(", ".join(versions), 256),
            "state": _GRYPE_STATE.get(str(fix.get("state")), "unknown"),
        },
        "confidence": "high",
    }


# what a scanner examined on one host: (host_id, host_name, complete), or with the layer when it is
# not os_packages
Covered = tuple[str, str, bool] | tuple[str, str, bool, str]


def _coverage(entry: Covered) -> dict[str, Any]:
    host_id, host_name, complete, *layer = entry
    return {"host_id": host_id, "host_name": host_name, "layer": layer[0] if layer else LAYER, "complete": complete}


def batch(
    run_id: str,
    scanner: str,
    version: str,
    observed_at: datetime,
    hosts: list[Covered],
    observations: list[dict[str, Any]],
    part: str | None = None,
) -> bytes:
    """A findings batch (batch_version 1) covering `hosts`: (host_id, host_name, complete), or
    (host_id, host_name, complete, layer) for a layer other than os_packages. Only complete coverage
    retires findings a host no longer shows, and only in its own layer."""
    data = {
        "batch_version": 1,
        "run_id": f"{run_id}-{scanner}" + (f"-{part}" if part else ""),  # one batch per part of a run
        "scanner": {"name": scanner, "version": version},
        "observed_at": observed_at.isoformat(),
        "coverage": [_coverage(h) for h in hosts],
        "findings": observations,
    }
    return json.dumps(data, sort_keys=True).encode()
