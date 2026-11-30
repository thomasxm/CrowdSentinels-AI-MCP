"""When a configured detection-rules directory is absent, remind the user (don't silently skip).

detection-rules/ is a separate clone of elastic/detection-rules, missing on a fresh
checkout. Previously the hunting/TOML dirs were silently skipped — no rules, no message.
"""

import logging

from src.clients.common.rule_loader import RuleLoader


def test_missing_hunting_dir_warns(tmp_path, caplog):
    rl = RuleLoader(
        rules_directory=str(tmp_path),  # exists (empty) -> no rules-dir warning
        hunting_directory=str(tmp_path / "absent-hunting"),
    )
    with caplog.at_level(logging.WARNING):
        rl.load_all_rules()
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "hunting" in msgs and "not found" in msgs
    assert "elastic/detection-rules" in msgs  # actionable remediation


def test_missing_toml_dir_warns(tmp_path, caplog):
    rl = RuleLoader(
        rules_directory=str(tmp_path),
        toml_rules_directory=str(tmp_path / "absent-toml"),
    )
    with caplog.at_level(logging.WARNING):
        rl.load_all_rules()
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "TOML" in msgs and "not found" in msgs


def test_no_warning_when_dirs_not_configured(tmp_path, caplog):
    rl = RuleLoader(rules_directory=str(tmp_path))  # hunting/toml = None
    with caplog.at_level(logging.WARNING):
        rl.load_all_rules()
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "detection-rules directory not found" not in msgs
