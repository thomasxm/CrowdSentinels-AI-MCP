"""Population-aware substitution + value-semantics translation (OBS14, LIVE-verified).

The winlogbeat false-negative has two real feed shapes:
  * ECS-populated winlogbeat (the live range): process.name/event.category HAVE data,
    winlog.event_data.* are empty. Blind name substitution dragged the query onto the
    empty winlog fields -> 0 hits. Fix: prefer the MOST-populated field (keep ECS), and
    since nothing is substituted, do NOT value-translate -> the native ECS query matches.
  * classic Sysmon winlogbeat: winlog.event_data.* populated, ECS empty. Here fields ARE
    substituted to winlog, so value translation applies (category gate -> event-code gate,
    exact path match -> contains, EQL `process where` -> `any where`).
Live proof (range): the headline query returned 5 hits after the fix, 0 before.
"""

from src.clients.common.field_mapper import FieldMapper

# ECS-populated winlogbeat: ECS fields have data, winlog.event_data.* ~empty (real counts).
ECS_POP = {
    "process.name": 6466,
    "event.category": 18599,
    "event.type": 18609,
    "winlog.event_data.Image": 0,
    "winlog.event_data.NewProcessName": 0,
    "winlog.event_data.Category": 2,
    "winlog.event_id": 20494,
    "process.executable": 6482,
}
# Classic Sysmon winlogbeat: winlog.event_data.* populated, ECS ~empty.
SYSMON = {
    "process.name": 0,
    "event.category": 0,
    "event.type": 0,
    "winlog.event_data.Image": 50000,
    "winlog.event_data.NewProcessName": 40000,
    "winlog.event_data.Category": 45000,
    "winlog.event_id": 60000,
    "process.executable": 0,
}
AVAIL = set(ECS_POP) | set(SYSMON)  # both field families exist in the mapping


def _fm():
    return FieldMapper(client=None)


def test_ecs_feed_keeps_populated_ecs_fields():
    fm = _fm()
    assert fm.find_substitute("process.name", AVAIL, field_counts=ECS_POP) is None
    assert fm.find_substitute("event.category", AVAIL, field_counts=ECS_POP) is None


def test_ecs_feed_never_substitutes_name_to_another_ecs_field():
    # process.executable (6482) slightly outnumbers process.name (6466) but is a DIFFERENT
    # value (full path); substitution must never pick it over keeping process.name.
    assert _fm().find_substitute("process.name", AVAIL, field_counts=ECS_POP) is None


def test_sysmon_feed_substitutes_to_populated_winlog():
    assert _fm().find_substitute("process.name", AVAIL, field_counts=SYSMON) == "winlog.event_data.Image"


def test_unknown_counts_fall_back_to_name_only():
    # No field_counts -> original prefer-winlog behaviour.
    assert _fm().find_substitute("process.name", AVAIL) == "winlog.event_data.Image"


def test_ecs_feed_no_substitutions_and_no_translation():
    fm = _fm()
    q = 'FROM winlogbeat-* | WHERE event.category == "process" AND process.name == "powershell.exe"'
    subs = fm.compute_substitutions(q, AVAIL, ECS_POP)
    assert subs == {}, "populated ECS fields must not be substituted"
    tq, notes = fm.translate_value_semantics(q, subs, "esql")
    assert tq == q and notes == [], "no substitution -> no value translation -> native query runs"


def test_sysmon_feed_translates_and_substitutes_end_to_end():
    fm = _fm()
    q = 'FROM winlogbeat-* | WHERE event.category == "process" AND process.name == "powershell.exe"'
    subs = fm.compute_substitutions(q, AVAIL, SYSMON)
    assert subs.get("process.name", "").startswith("winlog.")
    assert subs.get("event.category", "").startswith("winlog.")
    tq, notes = fm.translate_value_semantics(q, subs, "esql")
    final = fm.substitute_fields_esql(tq, AVAIL, field_counts=SYSMON)
    assert 'LIKE "*powershell.exe*"' in final
    assert 'winlog.event_id == "1"' in final and 'winlog.event_id == "4688"' in final
    assert "winlog.event_data.Category" not in final
    assert notes


def test_eql_process_where_only_widened_when_category_substituted():
    fm = _fm()
    q = 'process where process.name == "powershell.exe"'
    # ECS feed: process.name kept -> no substitution -> head NOT widened, native EQL runs.
    subs_ecs = fm.compute_substitutions(q, AVAIL, ECS_POP)
    tq_ecs, notes_ecs = fm.translate_value_semantics(q, subs_ecs, "eql")
    assert tq_ecs == q and notes_ecs == []
    # Sysmon feed: process.name substituted -> head widened + contains via wildcard().
    subs_sys = fm.compute_substitutions(q, AVAIL, SYSMON)
    tq_sys, notes_sys = fm.translate_value_semantics(q, subs_sys, "eql")
    assert tq_sys.startswith("any where") and "wildcard(" in tq_sys and notes_sys
