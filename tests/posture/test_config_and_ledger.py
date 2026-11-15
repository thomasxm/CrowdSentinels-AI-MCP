"""Config loading (posture.yaml / scope.yaml), posture home resolution and the activity ledger."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from src.posture.config.loader import ConfigError, load_posture_config, load_scope
from src.posture.errors import LedgerError
from src.posture.home import resolve_home
from src.posture.ledger import append_entry, verify_ledger
from src.posture.server import posture_log_file


class TestHome:
    def test_env_override(self, tmp_path):
        home = resolve_home({"CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "h")})
        assert home.root == tmp_path / "h"
        assert home.scope_file == tmp_path / "h" / "config" / "scope.yaml"
        assert home.ledger_file == tmp_path / "h" / "state" / "ledger.jsonl"

    def test_default_is_under_crowdsentinel_dir(self):
        home = resolve_home({})
        assert home.root == Path.home() / ".crowdsentinel" / "posture"


class TestPostureConfig:
    def test_defaults_when_file_absent(self, posture_home):
        loaded = load_posture_config(resolve_home())
        assert loaded.source == "defaults"
        assert loaded.config.inventory.sources == ()
        assert loaded.config.remediation.enabled is False
        assert loaded.config.executor.default == "ansible_runner"

    def test_valid_file(self, posture_home, write_yaml):
        write_yaml(
            posture_home / "config" / "posture.yaml",
            {"config_version": 1, "tenant": "blue-team", "inventory": {"sources": ["/srv/inventory/prod.yml"]}},
        )
        loaded = load_posture_config(resolve_home())
        assert loaded.source == "file"
        assert loaded.config.tenant == "blue-team"
        assert loaded.config.inventory.sources == ("/srv/inventory/prod.yml",)

    @pytest.mark.parametrize(
        "content, fragment",
        [
            ("config_version: 1\nsurprise: true\n", "surprise"),
            ("config_version: 1\nexecutor: {default: aap}\n", "executor"),
            ("- just\n- a list\n", "mapping"),
            ("config_version: [unclosed\n", "YAML"),
        ],
    )
    def test_invalid_file_raises_config_error(self, posture_home, content, fragment):
        path = posture_home / "config" / "posture.yaml"
        path.parent.mkdir(parents=True)
        path.write_text(content)
        with pytest.raises(ConfigError) as err:
            load_posture_config(resolve_home())
        assert fragment in str(err.value)


class TestScopeLoading:
    def test_load_valid_scope(self, tmp_path, write_yaml, make_scope, now):
        scope = load_scope(write_yaml(tmp_path / "scope.yaml", make_scope(now)))
        assert scope.authorised_by.startswith("Head of Security Operations")

    def test_schema_error_names_the_field(self, tmp_path, write_yaml, make_scope, now):
        with pytest.raises(ConfigError) as err:
            load_scope(write_yaml(tmp_path / "scope.yaml", make_scope(now, include={"cidrs": ["0.0.0.0/0"]})))
        assert "include" in str(err.value)

    def test_missing_file(self, tmp_path):
        with pytest.raises(ConfigError):
            load_scope(tmp_path / "absent.yaml")


class TestLedger:
    def test_entries_are_hash_chained_and_private(self, tmp_path):
        path = tmp_path / "state" / "ledger.jsonl"
        first = append_entry(path, actor="analyst", action="scope_imported", subject="scope.yaml", detail={"a": 1})
        second = append_entry(path, actor="analyst", action="scope_imported", subject="scope.yaml", detail={"a": 2})
        assert second.prev_sha256 == first.sha256
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert verify_ledger(path).ok
        assert verify_ledger(path).entries == 2

    def test_tampering_is_detected(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        append_entry(path, actor="a", action="x", subject="s", detail={"v": 1})
        append_entry(path, actor="a", action="x", subject="s", detail={"v": 2})
        lines = path.read_text().splitlines()
        edited = json.loads(lines[0])
        edited["detail"] = {"v": 999}
        path.write_text(json.dumps(edited) + "\n" + lines[1] + "\n")
        result = verify_ledger(path)
        assert not result.ok
        assert result.first_bad_line == 1

    def test_absent_ledger_verifies_as_empty(self, tmp_path):
        result = verify_ledger(tmp_path / "none.jsonl")
        assert result.ok and result.entries == 0


def test_damaged_ledger_refuses_further_appends(tmp_path):
    path = tmp_path / "ledger.jsonl"
    append_entry(path, actor="a", action="x", subject="s", detail={})
    path.write_text(path.read_text() + "{not json\n")
    with pytest.raises(LedgerError, match="line 2"):
        append_entry(path, actor="a", action="x", subject="s", detail={})


def test_posture_never_logs_into_the_ir_log(tmp_path):
    home = resolve_home({"CROWDSENTINEL_POSTURE_HOME": str(tmp_path)})
    ir_only = {"CROWDSENTINEL_LOG_FILE": str(tmp_path / "ir.log")}
    assert posture_log_file(home, ir_only) == tmp_path / "logs" / "mcp-server.log"
    explicit = {**ir_only, "CROWDSENTINEL_POSTURE_LOG_FILE": str(tmp_path / "p.log")}
    assert posture_log_file(home, explicit) == tmp_path / "p.log"
