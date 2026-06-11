"""Authoritative MITRE ATT&CK validation for the CrowdSentinel mapping layer.

Validates EVERY technique ID, tactic, and technique<->tactic association that
``attack_mapping`` emits against the real ATT&CK Enterprise catalog
(https://attack.mitre.org/, via the mitre-attack/attack-stix-data STIX bundle).

The catalog is a committed snapshot at ``tests/data/attack_enterprise_catalog.json``;
regenerate it with ``uv run python scripts/refresh_attack_catalog.py``.

What this guarantees:
  * every emitted technique ID (e.g. T1055, T1003.001) is a REAL ATT&CK technique
  * every sub-technique's parent technique exists
  * every emitted tactic is one of the 14 real ATT&CK Enterprise tactics
  * every technique<->tactic pairing is one ATT&CK actually lists for that
    technique, UNLESS it is an explicitly-justified entry in
    ``KNOWN_TACTIC_DEVIATIONS`` below.

This does NOT claim CrowdSentinel maps all ~650 ATT&CK techniques — it
deliberately curates a high-signal subset. It guarantees that everything it
DOES map is authoritative and correct, and reports current coverage.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from src.clients.common import attack_mapping as am
from src.clients.common.attack_mapping import TechniqueRef, normalize_tactic

CATALOG_PATH = Path(__file__).parent / "data" / "attack_enterprise_catalog.json"
ATTACK_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# Technique<->tactic pairings we assign that fall OUTSIDE ATT&CK's listed tactic
# set for that technique, each with a justification. Keep this EMPTY unless a
# curated detection genuinely needs a tactic context ATT&CK doesn't enumerate;
# every entry is a reviewed, deliberate deviation. Format: (technique, our_tactic_shortname).
KNOWN_TACTIC_DEVIATIONS: dict[tuple[str, str], str] = {
    # (none currently — all pairings are ATT&CK-consistent as of v16.1)
}


def _load_catalog() -> dict:
    if not CATALOG_PATH.exists():
        pytest.skip(
            f"ATT&CK catalog snapshot missing at {CATALOG_PATH}. "
            "Run: uv run python scripts/refresh_attack_catalog.py"
        )
    return json.loads(CATALOG_PATH.read_text())


CATALOG = _load_catalog()
TECHNIQUES: dict[str, dict] = CATALOG["techniques"]
TACTIC_SHORTNAMES: set[str] = set(CATALOG["tactics"])


def _all_refs() -> list[tuple[str, TechniqueRef]]:
    """Every (source_label, TechniqueRef) emitted by the mapping layer."""
    refs: list[tuple[str, TechniqueRef]] = []
    for code, r in am.EVENT_CODE_MAP.items():
        refs.append((f"EVENT_CODE[{code}]", r))
    for pattern, r in am.CONTENT_PATTERNS.items():
        refs.append((f"CONTENT[{pattern}]", r))
    for artefact, lst in am.ARTEFACT_TO_TECHNIQUE.items():
        for r in lst:
            refs.append((f"ARTEFACT[{artefact}]", r))
    for ioc_type, lst in am.IOC_TYPE_TO_TECHNIQUE.items():
        for r in lst:
            refs.append((f"IOC_TYPE[{ioc_type}]", r))
    return refs


ALL_REFS = _all_refs()


def _our_tactic_shortname(ref: TechniqueRef) -> str:
    """Our Title-Case tactic -> ATT&CK tactic shortname (hyphenated)."""
    return normalize_tactic(ref.tactic).replace("_", "-")


@pytest.mark.parametrize("source,ref", ALL_REFS, ids=[s for s, _ in ALL_REFS])
def test_technique_id_is_well_formed(source: str, ref: TechniqueRef):
    assert ATTACK_ID_RE.match(ref.technique), f"{source}: malformed ATT&CK ID {ref.technique!r}"


@pytest.mark.parametrize("source,ref", ALL_REFS, ids=[s for s, _ in ALL_REFS])
def test_technique_exists_in_attack(source: str, ref: TechniqueRef):
    assert ref.technique in TECHNIQUES, (
        f"{source}: {ref.technique!r} is not a real ATT&CK technique "
        f"(catalog v{CATALOG['attack_version']})"
    )


@pytest.mark.parametrize("source,ref", ALL_REFS, ids=[s for s, _ in ALL_REFS])
def test_subtechnique_parent_exists(source: str, ref: TechniqueRef):
    if "." in ref.technique:
        parent = ref.technique.split(".")[0]
        assert parent in TECHNIQUES, f"{source}: parent {parent!r} of {ref.technique!r} missing"


@pytest.mark.parametrize("source,ref", ALL_REFS, ids=[s for s, _ in ALL_REFS])
def test_tactic_is_real_attack_tactic(source: str, ref: TechniqueRef):
    short = _our_tactic_shortname(ref)
    assert short in TACTIC_SHORTNAMES, (
        f"{source}: tactic {ref.tactic!r} -> {short!r} is not an ATT&CK tactic "
        f"(valid: {sorted(TACTIC_SHORTNAMES)})"
    )


@pytest.mark.parametrize("source,ref", ALL_REFS, ids=[s for s, _ in ALL_REFS])
def test_technique_tactic_association_is_authoritative(source: str, ref: TechniqueRef):
    short = _our_tactic_shortname(ref)
    if ref.technique not in TECHNIQUES:
        pytest.skip("covered by test_technique_exists_in_attack")
    attack_tactics = TECHNIQUES[ref.technique]["tactics"]
    if short in attack_tactics:
        return
    deviation = KNOWN_TACTIC_DEVIATIONS.get((ref.technique, short))
    assert deviation, (
        f"{source}: we map {ref.technique} to tactic {ref.tactic!r} ({short}), but ATT&CK "
        f"lists {ref.technique} under {attack_tactics}. Either fix the mapping or add a "
        f"justified entry to KNOWN_TACTIC_DEVIATIONS."
    )


def test_kill_chain_phase_derivable_for_every_ref():
    """Every emitted ref resolves to a kill-chain phase (or an explicit override)."""
    from src.clients.common.attack_mapping import _phase_for

    for source, ref in ALL_REFS:
        phase = _phase_for(ref)
        assert phase, f"{source}: {ref.technique}/{ref.tactic} yielded no kill-chain phase"


def test_coverage_floor_does_not_regress():
    """Guard against accidental shrinkage of the curated map (not a 100%-of-ATT&CK gate)."""
    techniques = {r.technique for _, r in ALL_REFS}
    tactics = {_our_tactic_shortname(r) for _, r in ALL_REFS}
    # Current curated coverage as of this commit; raise these as the maps grow.
    assert len(techniques) >= 25, f"technique coverage shrank to {len(techniques)}"
    assert len(tactics) >= 9, f"tactic coverage shrank to {len(tactics)}"


def test_emit_coverage_report(capsys):
    """Informational: print curated coverage vs the full ATT&CK catalog."""
    techniques = sorted({r.technique for _, r in ALL_REFS})
    tactics = sorted({_our_tactic_shortname(r) for _, r in ALL_REFS})
    total = len(TECHNIQUES)
    with capsys.disabled():
        print(
            f"\n[ATT&CK coverage] v{CATALOG['attack_version']}: "
            f"{len(techniques)} techniques mapped of {total} catalog techniques "
            f"({100 * len(techniques) / total:.1f}%); "
            f"{len(tactics)}/{len(TACTIC_SHORTNAMES)} tactics touched."
        )
    assert techniques  # sanity
