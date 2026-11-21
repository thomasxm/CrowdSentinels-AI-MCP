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

from src.posture.scanners.os_packages import OS_PACKAGE_TYPES, ScanError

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
MAX_INVENTORY_BYTES = 128 * 1024 * 1024
MAX_COMPONENTS = 250_000
MAX_PATHS_PER_COMPONENT = 64
_LOCATION = re.compile(r"syft:location:\d+:path")
_PACKAGE_ID = re.compile(r"[?&]package-id=([0-9a-f]{1,64})(?:&|$)")
_BARE_ID = re.compile(r"([0-9a-f]{1,64})")
_OWNED = re.compile(r"([0-9a-f]{1,64}) ([0-9a-f]{1,64})")
_STATUS = re.compile(
    r"(?:rc=(?P<rc>\d{1,3}) uid=(?P<uid>\d{1,10})|(?P<skipped>skipped)) arch=(?P<arch>[A-Za-z0-9_]{1,32})"
)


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

    def paths(self, purl: Any) -> tuple[str | None, ...]:
        """Where a matched component lives; (None,) when the inventory gave no location."""
        key = purl_key(purl)
        return self.locations.get(key, (None,)) if key else (None,)


def _paths(component: dict[str, Any]) -> list[str]:
    """The component's locations, absolute: Syft writes them relative to the scanned root (`/`)."""
    found = []
    for prop in component.get("properties") or []:
        if isinstance(prop, dict) and _LOCATION.fullmatch(str(prop.get("name", ""))):
            value = "/" + str(prop.get("value", ""))[:1024].lstrip("/")
            if value != "/" and "\x00" not in value and ".." not in value.split("/"):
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
    return name, version


def owned(text: str) -> frozenset[tuple[str, str]]:
    """(owner id, component id) pairs from OWNED_TEMPLATE's output; other lines are ignored."""
    lines = text.splitlines()[:MAX_COMPONENTS]
    return frozenset((m[1], m[2]) for line in lines if (m := _OWNED.fullmatch(line.strip())))


def _package_id(component: dict[str, Any]) -> str | None:
    """Syft's id for a component: its whole bom-ref, or the bom-ref's package-id when it has a purl."""
    ref = str(component.get("bom-ref", ""))[:2048]
    found = _PACKAGE_ID.search(ref) or _BARE_ID.fullmatch(ref)
    return found[1] if found else None


def _kind(component: dict[str, Any]) -> str:
    """Package type: from the purl, else Syft's own record of it (a package without a purl)."""
    key = purl_key(component.get("purl"))
    if key:
        return key[0]
    for prop in component.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "syft:package:type":
            return str(prop.get("value", "")).lower()
    return ""


def _os_owned(components: list[dict[str, Any]], pairs: frozenset[tuple[str, str]]) -> set[str]:
    """Ids of the components inside a file an OS package (deb, rpm, apk) installed."""
    kinds = {pid: _kind(c) for c in components if (pid := _package_id(c))}
    return {child for parent, child in pairs if kinds.get(parent) in OS_PACKAGE_TYPES}


def read(content: bytes, ownership: frozenset[tuple[str, str]] = frozenset()) -> AppInventory:
    """The host's inventory minus its OS packages and what is inside their files (`ownership`, see
    owned()). Raises ScanError on anything that is not a bounded CycloneDX document with a
    component list."""
    if len(content) > MAX_INVENTORY_BYTES:
        raise ScanError(f"the inventory is larger than {MAX_INVENTORY_BYTES} bytes")
    try:
        document = json.loads(content)
    except ValueError as exc:
        raise ScanError("the inventory is not JSON") from exc
    components = document.get("components") if isinstance(document, dict) else None
    if not isinstance(components, list) or not all(isinstance(c, dict) for c in components):
        raise ScanError("the inventory has no component list")
    if len(components) > MAX_COMPONENTS:
        raise ScanError(f"the inventory has more than {MAX_COMPONENTS} components")
    kept, kinds, locations, inside = [], Counter(), {}, _os_owned(components, ownership)
    for component in components:
        key = purl_key(component.get("purl"))
        if component.get("type") == "operating-system":
            kept.append(component)
            continue
        if key is None or key[0] in OS_PACKAGE_TYPES or _package_id(component) in inside:
            continue
        kept.append(component)
        kinds[key[0]] += 1
        merged = set(locations.get(key, ())) | set(_paths(component))
        locations[key] = tuple(sorted(merged))[:MAX_PATHS_PER_COMPONENT]
    inventory = {
        k: v for k, v in document.items() if k in ("bomFormat", "specVersion", "metadata", "serialNumber", "version")
    }
    inventory["components"] = kept
    return AppInventory(
        json.dumps(inventory, sort_keys=True).encode(),
        sum(kinds.values()),
        dict(sorted(kinds.items())),
        {k: v for k, v in locations.items() if v},
        sum(1 for c in components if _package_id(c) in inside),
    )


def status(text: str) -> tuple[bool, str | None]:
    """(the inventory is complete, why not) from the run's one-line status file."""
    found = _STATUS.fullmatch(" ".join(text.split()))
    if not found:
        return False, "inventory: no status from the host" if not text.strip() else "inventory: unreadable status"
    if found["skipped"]:
        return False, f"inventory: no pinned Syft build for {found['arch']}: not taken"
    if found["rc"] != "0":
        return False, f"inventory: Syft failed (exit {found['rc']}): partial at most"
    if found["uid"] != "0":
        return False, "inventory: taken as a not root identity: unreadable directories are missing; nothing is retired"
    return True, None
