"""sshd's configuration as SshdConfig reads it (src/posture/scanners/sshd_config.py): the budget
and how a directive lands by scope. The layouts themselves are in test_triage.py."""

from __future__ import annotations

from src.posture.scanners.sshd_config import SshdConfig, read_sshd


def _empty() -> SshdConfig:
    return read_sshd([], etc_absent=True)  # no files: nothing read, no gap


def test_spend_counts_down_and_names_the_cut_once():
    config = _empty()
    assert config.main is None and config.gaps == []
    config.work = 3
    assert config.spend() and config.spend(2)
    assert not config.spend() and not config.spend(5)
    assert len(config.gaps) == 1 and "the rest was not read" in config.gaps[0]


def test_directive_lands_by_scope():
    config = _empty()
    assert config.directive("/x", ("permitrootlogin", ["Yes"]), 0, "", False) == ""
    assert config.directive("/x", ("passwordauthentication", ["no"]), 0, "all", False) == "all"
    assert config.directive("/x", ("permitemptypasswords", ["yes"]), 0, "some", False) == "some"
    assert config.values == {"permitrootlogin": "yes"} and config.every == {"passwordauthentication": "no"}
    assert config.matched == {"permitemptypasswords": ["yes"]}


def test_directive_reads_match_lines_and_keeps_keys_settings():
    config = _empty()
    assert config.directive("/x", ("match", ["all"]), 0, "", False) == "all"
    assert config.directive("/x", ("match", ["all"]), 0, "", True) == "some"  # included from a conditional Match
    assert config.directive("/x", ("match", ["User", "backup"]), 0, "", False) == "some"
    assert config.directive("/x", ("match", ["invalid-user"]), 0, "", False) is None
    assert any("Match" in gap for gap in config.gaps)
    config.directive("/x", ("authorizedkeysfile", [".ssh/authorized_keys", "/etc/keys/%u"]), 0, "", False)
    assert config.keys == [("authorizedkeysfile", [".ssh/authorized_keys", "/etc/keys/%u"])]


def test_a_line_with_quotes_sshd_refuses_is_a_gap():
    config = _empty()
    assert config.directive("/etc/ssh/sshd_config", ("banner", None), 0, "", False) == ""
    assert config.gaps == ["/etc/ssh/sshd_config has a line with quotes sshd refuses"]
