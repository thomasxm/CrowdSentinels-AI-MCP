"""Chainsaw must resolve a relative sigma_rules_path against the data roots.

Regression: hunt() passed sigma_path/mapping_path straight to the chainsaw subprocess,
which has no cwd override — so a relative "chainsaw/sigma/rules/..." resolved against the
MCP server's cwd and failed. Now they go through _resolve_path like evtx_path.
"""

from src.clients.common.chainsaw_client import ChainsawClient


def _client(chainsaw_dir):
    c = ChainsawClient.__new__(ChainsawClient)
    c.chainsaw_dir = chainsaw_dir
    return c


def test_relative_sigma_path_resolved_under_chainsaw_dir(tmp_path):
    (tmp_path / "sigma" / "rules" / "windows").mkdir(parents=True)
    resolved = _client(tmp_path)._resolve_path("sigma/rules/windows", "Sigma rules")
    assert resolved == str(tmp_path / "sigma" / "rules" / "windows")


def test_basename_fallback_under_chainsaw_dir(tmp_path):
    (tmp_path / "process_access").mkdir()
    resolved = _client(tmp_path)._resolve_path("some/other/process_access", "Sigma rules")
    assert resolved == str(tmp_path / "process_access")


def test_absolute_existing_path_returned_resolved(tmp_path):
    d = tmp_path / "abs_rules"
    d.mkdir()
    assert _client(tmp_path)._resolve_path(str(d)) == str(d.resolve())


def test_missing_path_falls_back_to_input(tmp_path):
    assert _client(tmp_path)._resolve_path("does/not/exist") == "does/not/exist"


def test_evtx_delegates_to_resolve_path(tmp_path):
    (tmp_path / "EVTX-ATTACK-SAMPLES").mkdir()
    assert _client(tmp_path)._resolve_evtx_path("EVTX-ATTACK-SAMPLES") == str(tmp_path / "EVTX-ATTACK-SAMPLES")
