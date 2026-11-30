"""Tests for the Linux auditd (ECS auditbeat) detection rule pack and the
suggest_rules_for_data Linux mapping fix.

The 159 pre-existing ``linux__auditd__*`` rules query RAW auditd fields
(``type:EXECVE``/``a0``) that never match the range's ECS auditbeat
(``process.name``/``process.args``). These new rules live under a distinct
``auditbeat`` log_source so suggestions return ONLY the working ECS rules.
"""

from src.clients.common.rule_loader import DetectionRule, RuleLoader
from src.paths import get_rules_dir
from src.tools.rule_management import _suggested_log_sources

EXPECTED = {
    "linux_auditbeat_lnx_auditd_t1003_008_etc_shadow_read_lucene": ("credential_access", "T1003.008"),
    "linux_auditbeat_lnx_auditd_t1003_008_etc_passwd_access_lucene": ("credential_access", "T1003.008"),
    "linux_auditbeat_lnx_auditd_t1140_base64_decode_lucene": ("defense_evasion", "T1140"),
    "linux_auditbeat_lnx_auditd_t1059_004_reverse_shell_lucene": ("execution", "T1059.004"),
    "linux_auditbeat_lnx_auditd_t1071_001_susp_user_agent_lucene": ("command_and_control", "T1071.001"),
    "linux_auditbeat_lnx_auditd_t1105_ingress_download_tmp_lucene": ("command_and_control", "T1105"),
    "linux_auditbeat_lnx_auditd_t1222_chmod_susp_location_lucene": ("defense_evasion", "T1222"),
    "linux_auditbeat_lnx_auditd_t1082_system_info_to_tmp_lucene": ("discovery", "T1082"),
    "linux_auditbeat_lnx_auditd_t1074_001_tmp_loot_staging_lucene": ("collection", "T1074.001"),
    "linux_auditbeat_lnx_auditd_t1053_autostart_write_lucene": ("persistence", "T1053"),
}


def _load():
    rl = RuleLoader(rules_directory=str(get_rules_dir()))
    rl.load_all_rules()
    return rl


def test_all_ten_ecs_linux_rules_load():
    rl = _load()
    new = {rid: r for rid, r in rl.rules.items() if r.platform == "linux" and r.log_source == "auditbeat"}
    assert len(new) == 10, f"expected 10 ECS linux rules, got {sorted(new)}"


def test_rule_metadata_tactics_and_techniques():
    rl = _load()
    for rule_id, (tactic, technique) in EXPECTED.items():
        rule = rl.rules.get(rule_id)
        assert rule is not None, f"missing {rule_id}"
        assert rule.platform == "linux"
        assert rule.log_source == "auditbeat"
        assert rule.rule_type == "lucene"
        assert tactic in rule.mitre_tactics, f"{rule_id}: tactic {tactic} not in {rule.mitre_tactics}"
        assert technique in rule.mitre_techniques, f"{rule_id}: technique {technique} not in {rule.mitre_techniques}"


def test_rule_queries_target_ecs_not_raw_auditd():
    rl = _load()
    for rule_id in EXPECTED:
        q = rl.rules[rule_id].query
        assert q.strip(), f"{rule_id} empty"
        assert "event.module:auditd" in q, f"{rule_id} must scope to auditd module"
        # Must use ECS process fields, never the raw-auditd a0/a1/type:EXECVE shape.
        assert "process." in q
        assert "type:EXECVE" not in q and "a0:" not in q


def test_command_and_control_category_now_maps_to_tactic():
    # Regression: 'command_and_control' matched none of {c2,beacon,callback,tunnel} before the fix.
    rule = DetectionRule(
        rule_id="x",
        name="lnx_auditd_t1071_001_susp_user_agent",
        rule_type="lucene",
        query="q",
        platform="linux",
        log_source="auditbeat",
        category="command_and_control",
        file_path="x",
    )
    RuleLoader(rules_directory=str(get_rules_dir()))._map_mitre_tactics(rule)
    assert "command_and_control" in rule.mitre_tactics


def test_technique_id_extraction_from_name():
    extract = RuleLoader._extract_mitre_techniques
    assert extract("lnx_auditd_t1071_001_susp_user_agent") == {"T1071.001"}
    assert extract("lnx_auditd_t1140_base64_decode") == {"T1140"}
    assert extract("foo_T1059.004_bar") == {"T1059.004"}
    assert extract("report1234_no_match") == set()  # boundary guard: not mid-word


def test_suggest_log_sources_maps_linux_auditbeat():
    assert _suggested_log_sources({}, {}, {"auditd": 100}, {"auditbeat": 100}) == {"auditbeat"}
    assert _suggested_log_sources({}, {}, {"auditd": 5}, {}) == {"auditbeat"}
    assert _suggested_log_sources({}, {}, {}, {"auditbeat": 5}) == {"auditbeat"}


def test_suggest_log_sources_windows_unaffected():
    assert _suggested_log_sources({"Security": 50}, {}, {}, {}) == {"builtin"}
    assert "sysmon" in _suggested_log_sources({"Microsoft-Windows-Sysmon/Operational": 1}, {}, {}, {})
    assert _suggested_log_sources({"unknown": 100}, {"unknown": 100}, {"unknown": 100}, {"unknown": 100}) == set()


# --- PR-A quick wins ---------------------------------------------------------


def test_search_rules_limit_surfaces_full_auditbeat_pack():
    """WS-4a: the old hardcoded per-source limit=5 returned 5 of 10 auditbeat
    rules. suggest_rules_for_data now passes max_rules_per_source (default 25)."""
    rl = _load()
    assert len(rl.search_rules(platform="linux", log_source="auditbeat", limit=5)) == 5
    assert len(rl.search_rules(platform="linux", log_source="auditbeat", limit=25)) == 10


def test_t1140_excludes_ssm_agent_self_decode():
    """WS-2a: base64-decode rule must exclude amazon-ssm-agent's own payloads
    while still matching a real base64 -d."""
    rl = _load()
    q = rl.rules["linux_auditbeat_lnx_auditd_t1140_base64_decode_lucene"].query
    assert "process.name:base64" in q
    assert "NOT" in q and "amazon" in q and "ssm" in q


def test_t1082_requires_tmp_staging_signal():
    """WS-2b: system-info rule keeps the clean sysinfo.cache branch but now
    requires a tmp/staging path for the bare-recon branch (kills the
    unattended-upgrade lsb_release/uname flood)."""
    rl = _load()
    q = rl.rules["linux_auditbeat_lnx_auditd_t1082_system_info_to_tmp_lucene"].query
    assert "sysinfo.cache" in q
    assert "tmp" in q
