"""Bare Lucene terms search a bounded list of text fields (src/clients/common/lucene_bounds.py).

2026-12-05, live range: the Sigma rule win_alert_mimikatz_keywords (20 *word* terms, no field name)
went to query_string with no fields; Elasticsearch expanded it over all 819 fields of
evtx-attack-samples and a 2 GB node died of heap exhaustion (java.lang.OutOfMemoryError, restart).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.clients.common import lucene_bounds as lb

MIMIKATZ = Path(__file__).resolve().parents[2] / "rules" / "windows__builtin__win_alert_mimikatz_keywords.lucene"
MIMIKATZ_QUERY = (
    MIMIKATZ.read_text().strip()
    if MIMIKATZ.exists()
    else r"(*dpapi\:\:masterkey* OR *Kiwi\ Legit\ Printer* OR *sekurlsa\:\:*) AND (NOT event.code:15)"
)
EVTX_FIELDS = {  # names from the range's evtx-attack-samples mapping, plus fields no bare term needs
    "@timestamp", "event.code", "host.name", "winlog.channel", "winlog.event_id", "winlog.record_id",
    "process.command_line", "process.command_line.keyword", "winlog.event_data.CommandLine",
    "winlog.event_data.CommandLine.keyword", "winlog.event_data.ScriptBlockText",
    "winlog.event_data.ScriptBlockText.keyword", "winlog.event_data.Image", "winlog.event_data.ImagePath",
    "winlog.event_data.ImagePath.keyword", "winlog.event_data.ProcessId", "winlog.event_data.LogonType",
    *(f"winlog.event_data.Field{i}" for i in range(800)),
}  # fmt: skip


def test_the_mimikatz_keyword_rule_has_bare_terms_and_gets_a_bounded_field_list():
    assert lb.has_bare_terms(MIMIKATZ_QUERY)
    clause = lb.query_string_clause(MIMIKATZ_QUERY, EVTX_FIELDS)["query_string"]
    assert clause["query"] == MIMIKATZ_QUERY and clause["lenient"] is True
    fields = clause["fields"]
    assert 0 < len(fields) <= lb.MAX_BARE_FIELDS
    assert {"winlog.event_data.CommandLine.keyword", "winlog.event_data.ScriptBlockText"} <= set(fields)
    assert not any(f.startswith("winlog.event_data.Field") or f in {"event.code", "winlog.event_data.ProcessId"}
                   for f in fields)  # fmt: skip


@pytest.mark.parametrize(
    "query",
    [
        "event.code:4688 AND winlog.event_data.CommandLine:*mimikatz*",
        'process.name:"powershell.exe" AND NOT user.name:(SYSTEM OR "LOCAL SERVICE")',
        "event.code:[4624 TO 4625] AND _exists_:winlog.event_data.TargetUserName",
        r"winlog.event_data.Image:*\\rundll32.exe",
        "*",
        "",
    ],
)
def test_a_fully_fielded_query_or_match_all_is_left_as_it_was(query):
    assert not lb.has_bare_terms(query)
    assert lb.query_string_clause(query, EVTX_FIELDS) == {"query_string": {"query": query}}


@pytest.mark.parametrize("query", ["mimikatz", '"Invoke-Mimikatz"', "event.code:1 AND *sekurlsa*"])
def test_a_bare_word_or_phrase_is_a_bare_term(query):
    assert lb.has_bare_terms(query)


def test_without_a_mapping_the_default_text_fields_are_used():
    assert lb.bare_term_fields(set()) == list(lb.DEFAULT_BARE_FIELDS)
    assert lb.bare_term_fields({"@timestamp", "event.code"}) == list(lb.DEFAULT_BARE_FIELDS)
