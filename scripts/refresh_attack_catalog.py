#!/usr/bin/env python3
"""Refresh the vendored MITRE ATT&CK Enterprise catalog snapshot.

Downloads the authoritative ATT&CK Enterprise STIX 2.1 bundle (the machine-
readable form of https://attack.mitre.org/) and distills it to a compact,
committed snapshot used by tests/test_attack_mapping_authoritative.py to
validate that every technique ID and tactic CrowdSentinel emits is real and
correctly associated.

Source of truth: mitre-attack/attack-stix-data (the same data that backs
attack.mitre.org). We pin to a released version for reproducibility; override
with ATTACK_STIX_URL or ATTACK_VERSION.

Usage:
    uv run python scripts/refresh_attack_catalog.py
    ATTACK_VERSION=16.1 uv run python scripts/refresh_attack_catalog.py

Output: tests/data/attack_enterprise_catalog.json
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "tests" / "data" / "attack_enterprise_catalog.json"
DEFAULT_VERSION = os.environ.get("ATTACK_VERSION", "16.1")
BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack"
URL = os.environ.get("ATTACK_STIX_URL", f"{BASE}/enterprise-attack-{DEFAULT_VERSION}.json")
UA = "Mozilla/5.0 (X11; Linux x86_64) crowdsentinel-attack-catalog-refresh"


def fetch(url: str) -> dict:
    # Hard scheme allowlist: only https. `curl --proto '=https'` enforces the
    # protocol at the transport layer, blocking file://, ftp://, etc. even if the
    # ATTACK_STIX_URL override is set to something unexpected (CWE-939 mitigation).
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing non-https ATT&CK source URL: {url!r}")
    proc = subprocess.run(
        ["curl", "--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time", "120", "-A", UA, url],
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def distill(bundle: dict) -> dict:
    techniques: dict[str, dict] = {}
    tactics: dict[str, str] = {}  # shortname -> display name
    attack_version = ""

    for obj in bundle.get("objects", []):
        otype = obj.get("type")
        if otype == "x-mitre-collection":
            attack_version = obj.get("x_mitre_version", attack_version)
        elif otype == "x-mitre-tactic":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tactics[obj["x_mitre_shortname"]] = obj.get("name", "")
        elif otype == "attack-pattern":
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            tech_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id", "").startswith("T"):
                    tech_id = ref["external_id"]
                    break
            if not tech_id:
                continue
            phase_names = sorted(
                {
                    p["phase_name"]
                    for p in obj.get("kill_chain_phases", [])
                    if p.get("kill_chain_name") == "mitre-attack"
                }
            )
            techniques[tech_id] = {
                "name": obj.get("name", ""),
                "tactics": phase_names,  # ATT&CK tactic shortnames, e.g. "defense-evasion"
                "sub": bool(obj.get("x_mitre_is_subtechnique", False)),
            }

    return {
        "source": URL,
        "attack_version": attack_version or DEFAULT_VERSION,
        "spec_version": bundle.get("spec_version", "2.1"),
        "technique_count": len(techniques),
        "tactics": dict(sorted(tactics.items())),
        "techniques": dict(sorted(techniques.items())),
    }


def main() -> int:
    print(f"Fetching ATT&CK Enterprise STIX: {URL}", file=sys.stderr)
    try:
        bundle = fetch(URL)
    except Exception as exc:  # noqa: BLE001
        print(f"FAILED to fetch {URL}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    snapshot = distill(bundle)
    if snapshot["technique_count"] < 500:
        print(
            f"Refusing to write: only {snapshot['technique_count']} techniques parsed "
            "(expected 500+). Bundle format may have changed.",
            file=sys.stderr,
        )
        return 3
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(snapshot, indent=1, sort_keys=False) + "\n")
    print(
        f"Wrote {OUT} — ATT&CK v{snapshot['attack_version']}, "
        f"{snapshot['technique_count']} techniques, {len(snapshot['tactics'])} tactics",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
