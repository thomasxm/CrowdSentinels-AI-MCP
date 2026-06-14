"""The Linux/auditd schema so detect_schema_for_index('auditbeat-*') resolves (was
'detected: false' -> fell back to Sysmon) and get_field_mapping returns ECS field names.
"""

from src.clients.common.schemas import detect_schema_from_index, get_schema


def test_auditbeat_index_detects_auditd_schema():
    s = detect_schema_from_index("auditbeat-*")
    assert s is not None
    assert s.schema_id == "auditd"


def test_datastream_auditbeat_detects():
    s = detect_schema_from_index(".ds-auditbeat-8.15.3-2026.06.14-000001")
    assert s is not None and s.schema_id == "auditd"


def test_command_line_maps_to_process_title():
    # auditbeat has no process.command_line; the full command is process.title.
    s = get_schema("auditd")
    assert s.get_field("command_line", "process_create") == "process.title"
    assert s.get_field("args", "process_create") == "process.args"
    assert s.get_field("process_name", "process_create") == "process.name"


def test_event_action_is_the_code_field():
    s = get_schema("auditd")
    assert s.event_code_field == "event.action"
    assert s.event_types["process_create"].event_code == "executed"


def test_auditd_schema_does_not_steal_winlogbeat():
    # winlogbeat-* must still resolve to sysmon, not the new auditd schema.
    assert detect_schema_from_index("winlogbeat-*").schema_id == "sysmon"
