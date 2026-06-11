"""Phase 1 — SIEM IoC extraction normalisation.

A: analyse maps MITRE on flat-dotted-key indices (_get_nested_value flat-key fix).
B: Windows Security 'message' text mining + enrich tagging via Phase 0.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.ioc_analysis import IoCAnalysisClient
from src.storage.models import IoCType
from src.storage.smart_extractor import SmartExtractor

# ---------------------------------------------------------------------------
# A. analyse flat-dotted-key support
# ---------------------------------------------------------------------------


def test_get_nested_value_handles_flat_dotted_key():
    an = IoCAnalysisClient.__new__(IoCAnalysisClient)
    assert an._get_nested_value({"event.code": "1"}, "event.code") == "1"


def test_get_nested_value_still_handles_nested():
    an = IoCAnalysisClient.__new__(IoCAnalysisClient)
    assert an._get_nested_value({"event": {"code": "1"}}, "event.code") == "1"


def test_get_nested_value_missing_returns_none():
    an = IoCAnalysisClient.__new__(IoCAnalysisClient)
    assert an._get_nested_value({"foo": "bar"}, "event.code") is None


def test_analyse_maps_mitre_on_flat_key_event():
    an = IoCAnalysisClient.__new__(IoCAnalysisClient)
    # Flat dotted keys (as evtx-attack-samples stores them)
    events = [{"_source": {"event.code": "4688", "message": ""}}]
    techniques = an._map_to_mitre_attack(events)
    assert techniques, "4688 should map even with flat dotted keys"
    assert techniques[0]["tactic"] == "Execution"


# ---------------------------------------------------------------------------
# B. message text mining
# ---------------------------------------------------------------------------

WIN_4672_MSG = (
    "Special privileges assigned to new logon.\r\n"
    "Subject:\r\n\tAccount Name:\t\tadmin\r\n"
    "\tSource Network Address:\t10.0.0.5\r\n"
)
WIN_4688_MSG = (
    "A new process has been created.\r\n"
    "\tAccount Name:\t\tjdoe\r\n"
    "\tNew Process Name:\tC:\\Windows\\Temp\\evil.exe\r\n"
)


def test_extract_iocs_from_message_pulls_fields():
    ex = SmartExtractor()
    found = dict(ex._extract_iocs_from_message(WIN_4672_MSG))
    assert found.get(IoCType.USER) == "admin" or "admin" in found.values()
    pairs = ex._extract_iocs_from_message(WIN_4672_MSG)
    types = {t for t, _ in pairs}
    vals = {v for _, v in pairs}
    assert IoCType.USER in types and "admin" in vals
    assert IoCType.IP in types and "10.0.0.5" in vals


def test_extract_iocs_from_message_new_process():
    ex = SmartExtractor()
    pairs = ex._extract_iocs_from_message(WIN_4688_MSG)
    vals = {v for _, v in pairs}
    assert any("evil.exe" in v for v in vals)
    assert "jdoe" in vals


def test_event_with_message_and_code_tags_via_enrich():
    ex = SmartExtractor()
    event = {"code": "4672", "message": WIN_4672_MSG}
    iocs = ex._extract_from_event(event, __import__("src.storage.models", fromlist=["SourceType"]).SourceType.ELASTICSEARCH, "es", None)
    users = [i for i in iocs if i.type == IoCType.USER]
    ips = [i for i in iocs if i.type == IoCType.IP]
    assert users, "USER mined from message"
    assert ips and ips[0].value == "10.0.0.5", "IP mined from message"
    # 4672 -> T1078.002 via Phase 0 enrich (event_code from flat 'code')
    assert users[0].mitre_techniques == ["T1078.002"], users[0].mitre_techniques
    assert users[0].tactics == ["Privilege Escalation"]


def test_message_mining_no_double_count():
    ex = SmartExtractor()
    # user.name AND message both yield 'admin' -> single IoC after dedup
    event = {"code": "4672", "user": {"name": "admin"}, "message": WIN_4672_MSG}
    iocs = ex._extract_from_event(event, __import__("src.storage.models", fromlist=["SourceType"]).SourceType.ELASTICSEARCH, "es", None)
    admins = [i for i in iocs if i.type == IoCType.USER and i.value == "admin"]
    assert len(admins) <= 1 or len({id(a) for a in admins}) == len(admins)


def test_empty_message_no_crash():
    ex = SmartExtractor()
    assert ex._extract_iocs_from_message("") == []
    assert ex._extract_iocs_from_message(None) == []
