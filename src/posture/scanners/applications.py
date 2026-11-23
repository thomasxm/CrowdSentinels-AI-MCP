"""The full software inventory of a host, matched on the controller.

The OS package scan (os_packages) reads only the host's package database, so anything installed
another way is invisible to it: language dependencies (npm, pip, gems, Composer, Maven jars and
the jars inside them), Go and Rust binaries with their embedded module lists, .NET assemblies.
collect_inventory.yml runs posture's pinned, hash-verified Syft on the host, as the scan identity
and without network, and fetches its CycloneDX inventory. Here the inventory is read with bounds,
the OS packages (already covered, with their own retirement rules) are dropped, and what is left
is matched by Trivy and Grype against posture's own databases, the same binaries and data as the
OS scan. Matches land in the `app_dependencies` layer, one finding per location (the lockfile,
jar or binary a component came from), so the same package in two applications is two findings.

The inventory is stored with the host's other SBOMs (src/posture/sboms.py) in posture's home, so
`posture sbom rematch` checks it again when the databases change; it never leaves the instance.
Coverage is complete only when Syft ran as root and finished: an unprivileged identity cannot read
every directory, so its inventory is partial and retires nothing.

A package Syft records with no package URL (a WordPress plugin, say: its type, name, version and
CPE only) is kept when it has a CPE, the one way a matcher can name its CVEs; it is keyed by its
type, name and version, and Grype matches it by that CPE.

Components inside a file an OS package installed (the Go modules in a distribution's own binaries,
say) are the OS vendor's to fix, through that package: the OS scan covers them, and Trivy and Grype
skip them in their own file system scans. Syft records that ownership; OWNED_TEMPLATE has it list
the pairs, and they are left out here the same way.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from src.posture.scanners.os_packages import OS_PACKAGE_TYPES, PACKAGE_DBS, ScanError

LAYER = "app_dependencies"
INVENTORY_FILE = "inventory.cdx.json"
STATUS_FILE = "inventory.status"
OWNED_FILE = "inventory.owned"
# a Syft output template (Go text/template over its JSON model): "<owner id> <component id>" for
# every component found inside a file another package installed
OWNED_TEMPLATE = (
    b'{{- range .artifactRelationships}}{{if eq .type "ownership-by-file-overlap"}}{{.parent}} {{.child}}\n'
    b"{{end}}{{end -}}\n"
)
MAX_INVENTORY_BYTES = 64 * 1024 * 1024  # parsing takes about 16 times this in memory
MAX_COMPONENTS = 250_000
MAX_PATHS_PER_COMPONENT = 4096  # copies of one component version; MAX_LOCATIONS bounds the host
MAX_LOCATIONS = 100_000  # paths kept per host, all components together
MAX_PATH = 1024
# an OS package recorded in one of these (the system's own package database: only root writes
# there) may claim the files a component was found in; a copy of a database anywhere else may not
SYSTEM_PACKAGE_DBS = frozenset(PACKAGE_DBS)
DPKG_STATUS_D = "/var/lib/dpkg/status.d/"  # one file per package (distroless images)
# what is passed on to Trivy and Grype: plain strings, nothing else a host sent
_FIELDS = ("type", "bom-ref", "group", "name", "version", "purl", "cpe")
_LOCATION = re.compile(r"syft:location:\d+:path")
# another posture run's Syft on the same host (a concurrent scan as another identity): its own
# modules are not the host's software; recognised by the folder posture makes and Syft's module
_POSTURE_SYFT = re.compile(r"/[^\x00]{0,256}/posture-inventory\.[A-Za-z0-9_]{1,64}/syft")
SYFT_MODULE = "github.com/anchore/syft"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PACKAGE_ID = re.compile(r"[?&]package-id=([0-9a-f]{1,64})(?:&|$)")
_BARE_ID = re.compile(r"([0-9a-f]{1,64})")
_OWNED = re.compile(r"([0-9a-f]{1,64}) ([0-9a-f]{1,64})")
_STATUS = re.compile(
    r"(?:rc=(?P<rc>\d{1,3}) uid=(?P<uid>\d{1,10})|(?P<skipped>skipped)) arch=(?P<arch>[A-Za-z0-9_]{1,32})"
)
_EXIT = {
    124: "Syft ran out of time: partial at most",
    126: "Syft could not run (the temporary directory may be on a file system that does not allow programs)",
    127: "Syft could not run (not found)",
    137: "Syft was stopped (out of time or memory): partial at most",
}


def purl_key(purl: Any) -> tuple[str, str, str] | None:
    """(type, namespace/name, version) of a package URL, lowercased and without qualifiers, so two
    tools' spellings of the same component compare equal."""
    if not isinstance(purl, str) or not purl.lower().startswith("pkg:") or "@" not in purl:
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    path, _, version = body.rpartition("@")
    kind, _, name = path.partition("/")
    return (kind.lower(), name.lower(), version.lower()) if kind and name and version else None


@dataclass(frozen=True)
class AppInventory:
    sbom: bytes  # CycloneDX: the host's OS component and every non-OS component, nothing else
    components: int
    kinds: dict[str, int]
    locations: dict[tuple[str, str, str], tuple[str, ...]] = field(default_factory=dict)
    os_owned: int = 0  # components left out: inside files an OS package installed
    problems: tuple[str, ...] = ()  # why this inventory cannot retire findings, even taken as root
    named: dict[tuple[str, str, str], tuple[str, str]] = field(default_factory=dict)  # see identity

    def _key(self, ref: Any) -> tuple[str, str, str] | None:
        key = (
            local_key(ref.get("type"), ref.get("name"), ref.get("version")) if isinstance(ref, dict) else purl_key(ref)
        )
        if key is not None and key not in self.locations and key not in self.named:  # a matcher's own URL
            decoded = (key[0], unquote(key[1]).strip().lower(), unquote(key[2]).strip().lower())
            return decoded if decoded in self.locations or decoded in self.named else key
        return key

    def paths(self, ref: Any) -> tuple[str | None, ...]:
        """Where a matched component lives, by its package URL, or by the {type, name, version} a
        matcher reports for one without (see local_key); (None,) when the inventory gave none."""
        key = self._key(ref)
        return self.locations.get(key, (None,)) if key else (None,)

    def identity(self, ref: Any) -> tuple[str, str] | None:
        """The name and version Syft recorded for a component it gave no package URL (a matcher
        names it by a package URL of its own, percent-encoded): its findings are named for what it
        is, whatever the matcher's spelling. None for any other component."""
        key = self._key(ref)
        return self.named.get(key) if key else None


def local_key(kind: Any, name: Any, version: Any) -> tuple[str, str, str] | None:
    """(type, name, version), lowercased, for a package without a package URL; None when one is
    missing, or the version is Syft's UNKNOWN (no matcher can name a CVE of it)."""
    parts = [str(p).strip().lower() if isinstance(p, str) else "" for p in (kind, name, version)]
    return (parts[0], parts[1], parts[2]) if all(parts) and parts[2] != "unknown" else None


def _clean(raw: Any) -> dict[str, Any] | None:
    """A component as posture passes it on: its plain string fields and properties, or None when
    the host sent anything else in their place."""
    if not isinstance(raw, dict):
        return None
    if any(key in raw and not isinstance(raw[key], str) for key in _FIELDS):
        return None
    properties = raw.get("properties", [])
    if not isinstance(properties, list) or not all(
        isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str) for p in properties
    ):
        return None
    component = {key: raw[key][:2048] for key in _FIELDS if key in raw}
    return {**component, "properties": [{"name": p["name"][:256], "value": p["value"][:2048]} for p in properties]}


def _paths(component: dict[str, Any]) -> list[str]:
    """The component's locations, absolute: Syft writes them relative to the scanned root (`/`)."""
    found = []
    for prop in component["properties"]:
        if _LOCATION.fullmatch(prop["name"]):
            value = "/" + prop["value"].lstrip("/")
            if value != "/" and len(value) <= MAX_PATH and not _CONTROL.search(value) and ".." not in value.split("/"):
                found.append(value)
    return found


def canonical(purl: Any) -> tuple[str, str] | None:
    """One name and version for a component whatever tool reports it: from its package URL,
    namespace/name and the version (Go without its `v` or `go` prefix). None: not a package URL."""
    key = purl_key(purl)
    if key is None:
        return None
    kind, name, version = key
    if kind == "golang":
        version = version.removeprefix("go").removeprefix("v")
    return (name, version) if name.strip() and version.strip() else None


def owned(text: str) -> frozenset[tuple[str, str]]:
    """(owner id, component id) pairs from OWNED_TEMPLATE's output; other lines are ignored."""
    lines = text.splitlines()[:MAX_COMPONENTS]
    return frozenset((m[1], m[2]) for line in lines if (m := _OWNED.fullmatch(line.strip())))


def _package_id(component: dict[str, Any]) -> str | None:
    """Syft's id for a component: its whole bom-ref, or the bom-ref's package-id when it has a purl."""
    ref = component.get("bom-ref", "")
    found = _PACKAGE_ID.search(ref) or _BARE_ID.fullmatch(ref)
    return found[1] if found else None


def _cpes(component: dict[str, Any]) -> bool:
    """Whether the component names a CPE (its own field, or Syft's further ones)."""
    return bool(component.get("cpe")) or any(p["name"].startswith("syft:cpe23") for p in component["properties"])


def _key(component: dict[str, Any]) -> tuple[str, str, str] | None:
    """The component's key: from its package URL, else, for a package Syft typed with a CPE to match
    by, its type, name and version."""
    key = purl_key(component.get("purl"))
    if key is not None or component.get("purl") or not _cpes(component):
        return key
    types = [p["value"] for p in component["properties"] if p["name"] == "syft:package:type"]
    return local_key(types[0], component.get("name"), component.get("version")) if types else None


def _kind(component: dict[str, Any]) -> str:
    """Package type: from the purl, else Syft's own record of it (a package without a purl)."""
    key = purl_key(component.get("purl"))
    if key:
        return key[0]
    types = [p["value"].lower() for p in component["properties"] if p["name"] == "syft:package:type"]
    return types[0] if types else ""


def _os_package(component: dict[str, Any]) -> bool:
    """An OS package recorded in the system's own package database (not a copy of one anywhere else;
    its other locations, such as its copyright file, prove nothing)."""
    return _kind(component) in OS_PACKAGE_TYPES and any(
        p in SYSTEM_PACKAGE_DBS or p.startswith(DPKG_STATUS_D) for p in _paths(component)
    )


def _posture_syft(components: list[dict[str, Any]]) -> set[str]:
    """Paths of posture's own Syft binaries (another run's, on the same host)."""
    return {
        path
        for c in components
        if any(p["name"] == "syft:metadata:mainModule" and p["value"] == SYFT_MODULE for p in c["properties"])
        for path in _paths(c)
        if _POSTURE_SYFT.fullmatch(path)
    }


def _os_owned(components: list[dict[str, Any]], pairs: frozenset[tuple[str, str]]) -> set[str]:
    """Ids of the components inside a file an OS package installed."""
    owners = {pid for c in components if (pid := _package_id(c)) and _os_package(c)}
    return {child for parent, child in pairs if parent in owners}


def _document(content: bytes) -> tuple[dict[str, Any], list[Any]]:
    if len(content) > MAX_INVENTORY_BYTES:
        raise ScanError(f"the inventory is larger than {MAX_INVENTORY_BYTES} bytes")
    try:
        document = json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise ScanError("the inventory is not JSON posture can read") from exc
    components = document.get("components") if isinstance(document, dict) else None
    if not isinstance(components, list):
        raise ScanError("the inventory has no component list")
    if len(components) > MAX_COMPONENTS:
        raise ScanError(f"the inventory has more than {MAX_COMPONENTS} components")
    return document, components


def read(content: bytes, ownership: frozenset[tuple[str, str]] = frozenset()) -> AppInventory:
    """The host's inventory minus its OS packages and what is inside their files (`ownership`, see
    owned()). Raises ScanError on anything that is not a bounded CycloneDX document with a
    component list; components the host sent malformed are left out and counted."""
    document, raw = _document(content)
    components = [c for c in map(_clean, raw) if c is not None]
    malformed, inside, ours = len(raw) - len(components), _os_owned(components, ownership), _posture_syft(components)
    kept, truncated, total = [], 0, 0
    kinds: Counter[str] = Counter()
    locations: dict[tuple[str, str, str], tuple[str, ...]] = {}
    named: dict[tuple[str, str, str], tuple[str, str]] = {}
    for component in components:
        key = _key(component)
        if component.get("type") == "operating-system":
            kept.append(component)
            continue
        if key is None or key[0] in OS_PACKAGE_TYPES or _package_id(component) in inside:
            continue
        if (paths := _paths(component)) and all(p in ours for p in paths):
            continue
        kept.append(component)
        kinds[key[0]] += 1
        if not component.get("purl"):  # what Syft calls it, for its findings (see identity)
            named.setdefault(key, (str(component.get("name"))[:256], str(component.get("version"))[:256]))
        merged = sorted(set(locations.get(key, ())) | set(_paths(component)))
        room = max(0, min(MAX_PATHS_PER_COMPONENT, MAX_LOCATIONS - total + len(locations.get(key, ()))))
        truncated += len(merged) > room
        total += min(len(merged), room) - len(locations.get(key, ()))
        locations[key] = tuple(merged[:room])
    problems = ([f"inventory: {malformed} malformed components left out"] if malformed else []) + (
        [f"inventory: {truncated} components have more locations than posture keeps"] if truncated else []
    )
    header = {k: v for k, v in document.items() if k in ("bomFormat", "specVersion", "serialNumber", "version")
              and isinstance(v, str | int) and not isinstance(v, bool) and len(str(v)) <= 256}  # fmt: skip
    return AppInventory(
        json.dumps({**header, "components": kept}, sort_keys=True).encode(),
        sum(kinds.values()),
        dict(sorted(kinds.items())),
        {k: v for k, v in locations.items() if v},
        sum(1 for c in components if _package_id(c) in inside),
        tuple(problems),
        named,
    )


def status(text: str) -> tuple[bool, str | None]:
    """(the inventory is complete, why not) from the run's one-line status file."""
    found = _STATUS.fullmatch(" ".join(text.split()))
    if not found:
        return False, "inventory: no status from the host" if not text.strip() else "inventory: unreadable status"
    if found["skipped"]:
        return False, f"inventory: no pinned Syft build for {found['arch']}: not taken"
    if found["rc"] != "0":
        code = int(found["rc"])
        return False, "inventory: " + _EXIT.get(code, f"Syft failed (exit {code}): partial at most")
    if found["uid"] != "0":
        return False, "inventory: taken as a not root identity: unreadable directories are missing; nothing is retired"
    return True, None
