"""hunt_suspicious_process_activity must not query an empty structured field (OBS26).

detect_schema_from_index picks Sysmon for winlogbeat-*, but an ECS-populated winlogbeat
feed leaves winlog.event_data.Image empty while process.name holds the data. Confirmed
live: the Sysmon query matched 0 rows AND 400'd on the absent field. Population-aware
correction switches to the ECS schema in that case.
"""

from unittest.mock import MagicMock

from src.clients.common.schemas import ECS_SCHEMA, SYSMON_SCHEMA
from src.tools.esql_hunting import _population_correct_schema


def _fm(counts):
    fm = MagicMock()
    fm.get_field_counts.return_value = counts
    return fm


def test_ecs_populated_winlogbeat_switches_to_ecs():
    fm = _fm({"winlog.event_data.Image": 0, "winlog.event_data.NewProcessName": 0, "process.name": 5709})
    assert _population_correct_schema(SYSMON_SCHEMA, fm, "winlogbeat-*") is ECS_SCHEMA


def test_real_sysmon_feed_keeps_sysmon():
    fm = _fm({"winlog.event_data.Image": 50000, "winlog.event_data.NewProcessName": 40000, "process.name": 0})
    assert _population_correct_schema(SYSMON_SCHEMA, fm, "winlogbeat-*") is SYSMON_SCHEMA


def test_unknown_counts_keep_schema():
    # -1 (unknown, e.g. no client) must not trigger a switch.
    fm = _fm({"winlog.event_data.Image": -1, "winlog.event_data.NewProcessName": -1, "process.name": -1})
    assert _population_correct_schema(SYSMON_SCHEMA, fm, "winlogbeat-*") is SYSMON_SCHEMA


def test_probe_failure_keeps_schema():
    fm = MagicMock()
    fm.get_field_counts.side_effect = RuntimeError("es down")
    assert _population_correct_schema(SYSMON_SCHEMA, fm, "winlogbeat-*") is SYSMON_SCHEMA


def test_ecs_schema_left_untouched():
    assert _population_correct_schema(ECS_SCHEMA, _fm({}), "auditbeat-*") is ECS_SCHEMA


def test_ecs_schema_matches_process_start_via_event_type():
    # ECS categorises with event.type (start/end/creation/...), not the free-text
    # event.action — otherwise `WHERE event.action == "start"` matched 0 rows on a
    # Sysmon-via-winlogbeat ECS feed while event.type == "start" matches (OBS26 part 2).
    from src.clients.common.schemas.query_builder import SchemaAwareQueryBuilder

    assert ECS_SCHEMA.event_code_field == "event.type"
    assert ECS_SCHEMA.event_types["process_create"].event_code == "start"
    q = (
        SchemaAwareQueryBuilder(schema=ECS_SCHEMA, index="winlogbeat-*", max_results=5)
        .build_process_bounds_query("powershell.exe")
        .query
    )
    assert 'event.type == "start"' in q
    assert "event.action ==" not in q
