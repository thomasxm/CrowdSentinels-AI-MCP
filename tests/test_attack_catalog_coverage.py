"""The full ATT&CK catalog fallback fills technique->tactic gaps the curated tables miss.

Before: tactics_for_technique only knew techniques present in the hand-curated tables, so
IDs like T1003.008 / T1074.001 / T1140 resolved to "Unknown" in reports. Now it falls back
to the authoritative ATT&CK Enterprise catalog (attack_catalog_data, generated from
mitre-attack/attack-stix-data).
"""

from src.clients.common.attack_catalog_data import ATTACK_VERSION, TECHNIQUE_TACTICS
from src.clients.common.attack_mapping import _authoritative_tactics, tactics_for_technique

# The exact techniques that showed "Unknown" in the live investigation reports.
GAP_CASES = {
    "T1003.008": "Credential Access",
    "T1074.001": "Collection",
    "T1140": "Defense Evasion",
}


def test_catalog_is_substantial():
    assert ATTACK_VERSION  # e.g. "16.1"
    assert len(TECHNIQUE_TACTICS) >= 500


def test_previously_unknown_techniques_now_resolve():
    for tid, tactic in GAP_CASES.items():
        assert tactics_for_technique(tid) == [tactic], f"{tid} -> {tactics_for_technique(tid)}"


def test_every_catalog_technique_resolves_nonempty():
    # No real ATT&CK technique should ever come back empty / "Unknown".
    missing = [tid for tid in TECHNIQUE_TACTICS if not tactics_for_technique(tid)]
    assert missing == [], f"{len(missing)} techniques resolved empty: {missing[:10]}"


def test_subtechnique_falls_back_to_parent():
    # A sub-technique ID absent from the catalog inherits its parent's tactic(s).
    assert _authoritative_tactics("T1059.999") == TECHNIQUE_TACTICS["T1059"]
    assert "Execution" in tactics_for_technique("T1059.999")


def test_unknown_technique_returns_empty():
    assert tactics_for_technique("T9999") == []
    assert tactics_for_technique("") == []


def test_curated_tables_still_resolve():
    # Curated coverage is unchanged (these never depended on the fallback).
    assert tactics_for_technique("T1110") == ["Credential Access"]  # from event 4625
    assert "Execution" in tactics_for_technique("T1059.001")


def test_multi_tactic_technique():
    # T1059 (Command and Scripting Interpreter) — catalog says Execution; curated agrees.
    assert "Execution" in tactics_for_technique("T1059")
    # T1547 spans Persistence + Privilege Escalation in ATT&CK.
    assert set(tactics_for_technique("T1547")) >= {"Persistence", "Privilege Escalation"}
