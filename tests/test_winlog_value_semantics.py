"""ES|QL/EQL value-semantics translation for winlogbeat (OBS14, headline false-negative).

Name-only field substitution renames ECS fields but not their VALUES, so on winlogbeat:
  - event.category == "process"  -> winlog.event_data.Category == "process" (never matches)
  - process.name == "powershell.exe" -> a full-path field == basename (never matches)
Both silently returned 0 hits against real attacks. translate_value_semantics rewrites
the category gate to the process event-code gate and exact path matches to contains, and
widens the EQL `process where` head to `any where`. It must be a no-op on native ECS.
"""
from src.clients.common.field_mapper import FieldMapper

# A winlogbeat index carries winlog.* fields; ECS/auditbeat does not.
WINLOG_FIELDS = {
    "winlog.event_id",
    "winlog.event_data.Image",
    "winlog.event_data.NewProcessName",
    "winlog.event_data.CommandLine",
    "winlog.event_data.Category",
    "event.code",
    "message",
}
ECS_FIELDS = {"process.name", "process.executable", "event.category", "event.type", "user.name", "host.name"}


def _fm():
    return FieldMapper(client=None)


def test_esql_curated_hunt_fixed_end_to_end():
    # The exact OBS14 curated-hunt shape that returned 0 hits on winlogbeat.
    q = 'FROM winlogbeat-* | WHERE event.category == "process" AND event.type == "start" ' 'AND process.name == "powershell.exe"'
    fm = _fm()
    translated, notes = fm.translate_value_semantics(q, WINLOG_FIELDS, "esql")
    final = fm.substitute_fields_esql(translated, WINLOG_FIELDS)

    # category/type gate -> winlog event-code gate (event.code renamed to winlog.event_id)
    assert 'winlog.event_id == "1"' in final and 'winlog.event_id == "4688"' in final
    assert "winlog.event_data.Category" not in final, "broken category predicate must be gone"
    # exact process.name -> contains on the substituted full-path field
    assert 'LIKE "*powershell.exe*"' in final
    assert '== "powershell.exe"' not in final
    assert notes, "translation notes must be surfaced for the analyst"


def test_eql_process_where_fixed_end_to_end():
    q = 'process where process.name == "powershell.exe"'
    fm = _fm()
    translated, notes = fm.translate_value_semantics(q, WINLOG_FIELDS, "eql")
    final = fm.substitute_fields_eql(translated, WINLOG_FIELDS)

    assert final.startswith("any where"), "category head must widen to `any where` on winlogbeat"
    assert "wildcard(" in final and '"*powershell.exe*"' in final
    assert '== "powershell.exe"' not in final
    assert notes


def test_noop_on_ecs_index():
    q = 'FROM auditbeat-* | WHERE event.category == "process" AND process.name == "curl"'
    translated, notes = _fm().translate_value_semantics(q, ECS_FIELDS, "esql")
    assert translated == q, "ECS/auditbeat queries must be left exactly as-is"
    assert notes == []


def test_already_wildcarded_value_left_alone():
    q = 'FROM winlogbeat-* | WHERE process.name LIKE "*powershell*"'
    translated, _ = _fm().translate_value_semantics(q, WINLOG_FIELDS, "esql")
    # no double-wrapping: the existing wildcard match is untouched
    assert 'LIKE "*powershell*"' in translated
    assert "**" not in translated


def test_non_path_field_exact_match_untouched():
    # host.name is NOT a path field — an exact match on it is correct, keep it.
    q = 'FROM winlogbeat-* | WHERE host.name == "WIN-DC01" AND process.name == "cmd.exe"'
    translated, _ = _fm().translate_value_semantics(q, WINLOG_FIELDS, "esql")
    assert 'host.name == "WIN-DC01"' in translated
    assert 'process.name LIKE "*cmd.exe*"' in translated


def test_disabled_and_unknown_lang_are_noops():
    q = 'process where process.name == "x"'
    assert _fm().translate_value_semantics(q, WINLOG_FIELDS, "eql", enabled=False) == (q, [])
    assert _fm().translate_value_semantics(q, WINLOG_FIELDS, "lucene") == (q, [])
