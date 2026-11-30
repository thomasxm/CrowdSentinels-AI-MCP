"""Fixes for the 4 false-negatives Codex flagged on PR #12.

P1a: event.type=="start" gate must be neutralised on a winlog feed even when event.type
     has no winlog alias to substitute to (else a dead predicate zero-hits the query).
P1b: a scheduled task / autorun launching a SIGNED LOLBin with an abused command
     (encoded PowerShell) must not be dropped by signature trust.
P2 : payload-backed VR timeline rows must survive the benign-VR cap (marked non-INFO).
"""

from src.clients.common.field_mapper import FieldMapper
from src.storage.models import IoCType, Severity, SourceType
from src.storage.smart_extractor import SmartExtractor

# Classic Sysmon feed: winlog process fields populated, ECS empty, NO winlog.event_data.Type.
SYSMON = {
    "process.name": 0,
    "event.category": 0,
    "event.type": 0,
    "winlog.event_data.Image": 50000,
    "winlog.event_data.Category": 45000,
    "winlog.event_id": 60000,
}
AVAIL = set(SYSMON)  # note: winlog.event_data.Type is intentionally absent


# ---- P1a: event.type gate ----
def test_event_type_gate_neutralised_without_winlog_alias():
    fm = FieldMapper(client=None)
    q = 'FROM winlogbeat-* | WHERE event.category == "process" AND event.type == "start" AND process.name == "cmd.exe"'
    subs = fm.compute_substitutions(q, AVAIL, SYSMON)
    assert "event.type" not in subs, "no winlog.event_data.Type alias -> event.type isn't substituted"
    tq, notes = fm.translate_value_semantics(q, subs, "esql")
    assert 'event.type == "start"' not in tq, "dead event.type predicate must be rewritten away"
    assert 'event.code == "1"' in tq and 'event.code == "4688"' in tq


# ---- P1b: payload-backed trusted task ----
def test_signed_lolbin_task_with_encoded_command_not_suppressed():
    ex = SmartExtractor()
    row = {
        "OSPath": "C:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\UpdateHealth",
        "Command": "powershell.exe",
        "ExpandedCommand": "powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAA==",
        "Signer": "(Verified) Microsoft Windows",
    }
    # signature trust must NOT win over the command payload
    assert ex._vr_row_has_suspicious_command(row) is True
    assert ex._vr_timeline_row_is_benign(row, "Windows.System.TaskScheduler") is False
    iocs = ex.extract_iocs_from_velociraptor({"events": [row]}, "velociraptor_scheduled_tasks")
    assert any(i.type == IoCType.COMMANDLINE for i in iocs), "the encoded-command task must survive"


def test_benign_signed_task_still_suppressed():
    ex = SmartExtractor()
    row = {
        "OSPath": "C:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\Defrag\\ScheduledDefrag",
        "Command": "C:\\Windows\\System32\\defrag.exe",
        "ExpandedCommand": "C:\\Windows\\System32\\defrag.exe -c",
        "Signer": "(Verified) Microsoft Windows",
    }
    assert ex._vr_row_has_suspicious_command(row) is False
    assert ex._vr_timeline_row_is_benign(row, "Windows.System.TaskScheduler") is True


def test_bypass_noprofile_alone_not_flagged():
    # common in benign SSM/winlogbeat install tasks — must NOT be treated as suspicious
    ex = SmartExtractor()
    row = {"ExpandedCommand": "powershell.exe -ExecutionPolicy Bypass -NoProfile -File C:\\range\\bootstrap.ps1"}
    assert ex._vr_row_has_suspicious_command(row) is False


# ---- P2: payload-backed VR timeline row survives the cap ----
def test_signed_task_running_staging_script_not_trusted():
    # cmd.exe /c C:\Users\Public\payload.bat — signed shell, but launches a user-writable
    # payload; must not be trusted by signature alone (Codex re-review P2).
    ex = SmartExtractor()
    row = {
        "OSPath": "C:\\Windows\\System32\\Tasks\\Updater",
        "Command": "cmd.exe",
        "ExpandedCommand": "cmd.exe /c C:\\Users\\Public\\payload.bat",
        "Signer": "(Verified) Microsoft Windows",
    }
    assert ex._vr_row_has_suspicious_command(row) is True
    assert ex._vr_timeline_row_is_benign(row, "Windows.System.TaskScheduler") is False


def test_signed_task_from_programdata_still_benign():
    # the range's benign SSM tasks run from ProgramData — must NOT be flagged (no re-flood).
    ex = SmartExtractor()
    row = {
        "OSPath": "C:\\Windows\\System32\\Tasks\\Amazon\\SSM\\Update",
        "ExpandedCommand": "C:\\ProgramData\\Amazon\\SSM\\ssm-agent-worker.exe",
        "Signer": "(Verified) Amazon.com",
    }
    assert ex._vr_row_has_suspicious_command(row) is False


def test_embedded_ip_url_extracted_from_process_args():
    # auditbeat/ECS Linux command lives in process.args array (Codex re-review P2).
    ex = SmartExtractor()
    event = {"process": {"args": ["curl", "-s", "http://10.50.1.99/x"]}}
    iocs = ex.extract_iocs_from_elasticsearch({"events": [event]})
    assert any(i.type == IoCType.IP and i.value == "10.50.1.99" for i in iocs)
    assert any(i.type == IoCType.URL and "10.50.1.99" in i.value for i in iocs)


def test_payload_task_timeline_event_is_not_info():
    ex = SmartExtractor()
    rows = [
        {
            "OSPath": "C:\\Windows\\System32\\Tasks\\Evil",
            "Mtime": "2026-07-04T10:00:00Z",
            "ExpandedCommand": "powershell -EncodedCommand VwBy",
        }
    ]
    tl = ex.extract_timeline_events_from_velociraptor(
        rows, "velociraptor_scheduled_tasks", "Windows.System.TaskScheduler"
    )
    assert tl, "payload-backed task must produce a timeline event"
    assert tl[0].severity == Severity.MEDIUM, "so it is NOT capped as benign VR (info)"
    assert tl[0].source == SourceType.VELOCIRAPTOR
