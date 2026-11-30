"""VR bulk-artefact tools accept a name_filter to reach a specific row.

Bulk artefacts (shimcache/amcache/scheduled_tasks/autoruns) truncate and cap IoCs, and
there was no way to target a specific attacker row by name — it sorted past the cap and
was lost. _filter_vr_rows_by_name keeps only rows matching a case-insensitive regex.
"""

from src.tools.velociraptor_tools import _filter_vr_rows_by_name

ROWS = [
    {"Name": "svchost.exe", "Path": "C:\\Windows\\System32\\svchost.exe"},
    {"EntryName": "attack-tools.ps1", "EntryPath": "C:\\Users\\Public\\attack-tools.ps1"},
    {"Name": "cmd.exe", "CommandLine": "cmd /c whoami"},
    {"OSPath": "C:\\ProgramData\\evil\\payload.dll"},
]


def test_empty_filter_returns_all():
    assert _filter_vr_rows_by_name(ROWS, "") == ROWS


def test_matches_by_name_field():
    out = _filter_vr_rows_by_name(ROWS, "attack-tools")
    assert len(out) == 1 and out[0]["EntryName"] == "attack-tools.ps1"


def test_regex_and_case_insensitive():
    out = _filter_vr_rows_by_name(ROWS, r"payload\.dll|ATTACK-TOOLS")
    paths = {r.get("EntryName") or r.get("OSPath") for r in out}
    assert paths == {"attack-tools.ps1", "C:\\ProgramData\\evil\\payload.dll"}


def test_invalid_regex_falls_back_to_literal():
    # unbalanced paren -> literal substring, not a crash, not "match everything"
    out = _filter_vr_rows_by_name(ROWS, "svchost(")
    assert out == []  # no row literally contains "svchost("
    assert _filter_vr_rows_by_name([{"Name": "svchost(x"}], "svchost(") == [{"Name": "svchost(x"}]


def test_no_match_returns_empty():
    assert _filter_vr_rows_by_name(ROWS, "nonexistent-binary") == []
