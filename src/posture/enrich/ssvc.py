"""CISA's decision tables, as data (plan §9.2-9.3).

- `CISA_COORDINATOR`: SSVC "CISA Coordinator" tree 2.0.3 (Exploitation, Automatable, Technical
  Impact, Mission and Well-Being Impact -> track | track* | attend | act).
- `BOD_26_04`: Binding Operational Directive 26-04 (issued 2026-06-10; revokes BOD 22-01), Table 1
  remediation timelines (in KEV, publicly exposed, automatable, technical impact).

Source: CERT/CC SSVC, data/csv/cisa/cisa_coordinator_2_0_3.csv and cisa_bod_26_04_1_0_0.csv
(Copyright 2026 Carnegie Mellon University, MIT (SEI)-style licence), generated, not retyped. The
BOD table was checked row by row against Table 1 on cisa.gov (2026-11-14); its "forensic
investigation" is written as the directive's "forensic triage".
"""

from __future__ import annotations

MODEL = "cisa-ssvc-coordinator-2.0.3"
POLICY = "bod-26-04"

CISA_COORDINATOR: dict[tuple[str, str, str, str], str] = {
    ("none", "no", "partial", "low"): "track",
    ("none", "no", "partial", "medium"): "track",
    ("none", "no", "partial", "high"): "track",
    ("none", "no", "total", "low"): "track",
    ("none", "no", "total", "medium"): "track",
    ("none", "no", "total", "high"): "track*",
    ("none", "yes", "partial", "low"): "track",
    ("none", "yes", "partial", "medium"): "track",
    ("none", "yes", "partial", "high"): "attend",
    ("none", "yes", "total", "low"): "track",
    ("none", "yes", "total", "medium"): "track",
    ("none", "yes", "total", "high"): "attend",
    ("public poc", "no", "partial", "low"): "track",
    ("public poc", "no", "partial", "medium"): "track",
    ("public poc", "no", "partial", "high"): "track*",
    ("public poc", "no", "total", "low"): "track",
    ("public poc", "no", "total", "medium"): "track*",
    ("public poc", "no", "total", "high"): "attend",
    ("public poc", "yes", "partial", "low"): "track",
    ("public poc", "yes", "partial", "medium"): "track",
    ("public poc", "yes", "partial", "high"): "attend",
    ("public poc", "yes", "total", "low"): "track",
    ("public poc", "yes", "total", "medium"): "track*",
    ("public poc", "yes", "total", "high"): "attend",
    ("active", "no", "partial", "low"): "track",
    ("active", "no", "partial", "medium"): "track",
    ("active", "no", "partial", "high"): "attend",
    ("active", "no", "total", "low"): "track",
    ("active", "no", "total", "medium"): "attend",
    ("active", "no", "total", "high"): "act",
    ("active", "yes", "partial", "low"): "attend",
    ("active", "yes", "partial", "medium"): "attend",
    ("active", "yes", "partial", "high"): "act",
    ("active", "yes", "total", "low"): "attend",
    ("active", "yes", "total", "medium"): "act",
    ("active", "yes", "total", "high"): "act",
}

BOD_26_04: dict[tuple[str, str, str, str], str] = {
    ("no", "no", "no", "partial"): "fix on system upgrade",
    ("yes", "no", "no", "partial"): "14 days",
    ("no", "yes", "no", "partial"): "60 days",
    ("no", "no", "yes", "partial"): "60 days",
    ("no", "no", "no", "total"): "fix on system upgrade",
    ("yes", "yes", "no", "partial"): "14 days",
    ("yes", "no", "yes", "partial"): "14 days",
    ("no", "yes", "yes", "partial"): "14 days",
    ("yes", "no", "no", "total"): "14 days",
    ("no", "yes", "no", "total"): "14 days",
    ("no", "no", "yes", "total"): "60 days",
    ("yes", "yes", "yes", "partial"): "3 days",
    ("yes", "yes", "no", "total"): "3 days & forensic triage",
    ("yes", "no", "yes", "total"): "3 days & forensic triage",
    ("no", "yes", "yes", "total"): "3 days",
    ("yes", "yes", "yes", "total"): "3 days & forensic triage",
}

TIMELINE_DAYS = {
    "3 days": 3,
    "3 days & forensic triage": 3,
    "14 days": 14,
    "60 days": 60,
    "fix on system upgrade": None,
}


def decision(exploitation: str, automatable: str, technical_impact: str, mission_impact: str) -> str | None:
    """The CISA level for these decision points, or None if any is not a value of the tree."""
    return CISA_COORDINATOR.get((exploitation, automatable, technical_impact, mission_impact))


def timeline(in_kev: bool, publicly_exposed: bool, automatable: str, technical_impact: str) -> str | None:
    yes_no = ("yes" if in_kev else "no", "yes" if publicly_exposed else "no")
    return BOD_26_04.get((*yes_no, automatable, technical_impact))
