"""CLI command integration tests — subprocess execution.

Tests the actual `crowdsentinel` entry point as a subprocess,
verifying exit codes, stdout format, and stderr error messages.
"""

import json
import subprocess
import sys

import pytest


def run_cli(*args, stdin_data=None, timeout=30):
    """Run crowdsentinel CLI via the main() function in a subprocess.

    Works in both installed (pipx) and development (uv) environments.
    """
    # Build a small script that imports and calls main with sys.argv set
    arg_list = list(args)
    script = f"import sys; sys.argv = ['crowdsentinel'] + {arg_list!r}; from src.cli.main import main; main()"
    cmd = [sys.executable, "-c", script]

    result = subprocess.run(
        cmd,
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={
            **__import__("os").environ,
            "CROWDSENTINEL_RULES_DIR": "rules",
        },
    )
    return result.returncode, result.stdout, result.stderr


class TestCLIBasics:
    def test_version(self):
        code, out, _ = run_cli("--version")
        assert code == 0
        assert "crowdsentinel" in out

    def test_help(self):
        code, out, _ = run_cli("--help")
        assert code == 0
        assert "health" in out
        assert "hunt" in out
        assert "analyse" in out
        assert "auth" in out

    def test_analyse_help(self):
        code, out, _ = run_cli("analyse", "--help")
        assert code == 0
        assert "--mcp" in out
        assert "--model" in out
        assert "--max-steps" in out
        assert "--timeout" in out

    def test_rules_help(self):
        code, out, _ = run_cli("rules", "--help")
        assert code == 0
        assert "--type" in out
        assert "--tactic" in out

    def test_doctor_help(self):
        code, out, _ = run_cli("doctor", "--help")
        assert code == 0
        assert "Validate CrowdSentinel connector readiness" in out
        assert "--engine" in out

    def test_doctor_json_does_not_require_elasticsearch(self):
        code, out, _ = run_cli("doctor", "-o", "json")
        assert code == 0
        parsed = json.loads(out)
        assert parsed["server"]["name"] == "crowdsentinel-mcp-server"
        assert "connectors" in parsed
        assert "search" in parsed["connectors"]


class TestCLIAuth:
    def test_auth_status(self):
        code, out, _ = run_cli("auth", "status")
        assert code == 0
        assert "Authenticated:" in out

    def test_auth_logout_no_tokens(self):
        # This may or may not have tokens — just verify it doesn't crash
        code, out, _ = run_cli("auth", "logout")
        assert code == 0

    def test_auth_help(self):
        code, out, _ = run_cli("auth", "--help")
        assert code == 0
        assert "login" in out
        assert "status" in out
        assert "logout" in out
        assert "--provider" in out


def _es_available():
    """Check if Elasticsearch is reachable."""
    try:
        import httpx

        hosts = __import__("os").environ.get("ELASTICSEARCH_HOSTS", "http://localhost:9200")
        resp = httpx.get(hosts, timeout=3, verify=False)
        return resp.status_code in (200, 401)
    except Exception:
        return False


@pytest.mark.skipif(not _es_available(), reason="No Elasticsearch available")
class TestCLIAnalyseDeterministic:
    def test_analyse_empty_input(self):
        code, out, _ = run_cli("analyse", "-c", "test", stdin_data="{}")
        assert code == 0
        parsed = json.loads(out)
        assert parsed["severity_assessment"] == "low"

    def test_analyse_hunt_format(self):
        hunt_data = json.dumps(
            {
                "summary": {"total_hits": 1},
                "sample_events": [{"code": "4625", "message": "Failed login"}],
            }
        )
        code, out, _ = run_cli("analyse", "-c", "test failed auth", "-o", "summary", stdin_data=hunt_data)
        assert code == 0
        assert "severity=" in out
        assert "mitre=" in out

    def test_analyse_summary_format(self):
        hunt_data = json.dumps(
            {
                "summary": {"total_hits": 4},
                "sample_events": [
                    {"code": "4104", "message": "MiniDumpWriteDump lsass Get-Process lsass"},
                ],
            }
        )
        code, out, _ = run_cli("analyse", "-c", "PS investigation", "-o", "summary", stdin_data=hunt_data)
        assert code == 0
        assert "severity=critical" in out
        assert "T1003.001" in out

    def test_analyse_table_format(self):
        hunt_data = json.dumps(
            {
                "summary": {"total_hits": 1},
                "sample_events": [{"code": "4625", "message": "Failed login"}],
            }
        )
        code, out, _ = run_cli("analyse", "-c", "test", "-o", "table", stdin_data=hunt_data)
        assert code == 0
        assert "Analysis" in out
        assert "severity:" in out

    def test_analyse_no_stdin(self):
        code, _, err = run_cli("analyse", "-c", "test", stdin_data="")
        assert code == 1
        assert "no JSON" in err.lower() or "error" in err.lower()


class TestCLIAgentModeErrors:
    def test_mcp_no_api_key(self):
        """Agent mode without API key should error clearly."""
        import os

        env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")}
        script = (
            "import sys; "
            "sys.argv = ['crowdsentinel', 'analyse', '--mcp', '-c', 'test']; "
            "from src.cli.main import main; main()"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            input="{}",
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert result.returncode == 1
        assert "API" in result.stderr or "auth" in result.stderr.lower() or "configured" in result.stderr.lower()


class TestCLIDecode:
    """`crowdsentinel decode`: the CLI side of the decode_command MCP tool (CLI/MCP parity)."""

    def test_an_argument_is_decoded_and_its_iocs_shown(self):
        code, out, _ = run_cli("decode", "nocaeb/9.311.0.302//:ptth")
        data = json.loads(out)
        assert code == 0 and data["recipe"] == ["decode:reverse"]
        assert {"type": "url", "value": "http://203.0.113.9/beacon"} in data["iocs"]

    def test_stdin_is_read_when_no_argument_is_given(self):
        code, out, _ = run_cli("decode", stdin_data="uggc://203.0.113.9/ornpba\n")
        assert code == 0 and json.loads(out)["recipe"] == ["decode:rot_13"]

    def test_a_recipe_applies_named_operations_first(self):
        import base64

        xored = bytes(b ^ b"K3y"[i % 3] for i, b in enumerate(b"http://203.0.113.9/beacon"))
        recipe = '[{"op": "from_base64"}, {"op": "xor", "kwargs": {"key": "K3y", "key_type": "utf8"}}]'
        code, out, _ = run_cli("decode", base64.b64encode(xored).decode(), "--recipe", recipe)
        data = json.loads(out)
        assert code == 0 and data["recipe"][-1] == "recipe:xor(key='K3y', key_type='utf8')"
        assert {"type": "ip", "value": "203.0.113.9"} in data["iocs"]

    def test_a_refused_recipe_exits_2_with_the_reason(self):
        code, out, _ = run_cli("decode", "x", "--recipe", '["load_command"]')
        assert code == 2 and json.loads(out) == {"error": "unknown decoding operation: load_command"}

    def test_the_operations_a_recipe_can_use_are_listed(self):
        code, out, _ = run_cli("decode", "--list-operations")
        operations = json.loads(out)["operations"]
        assert code == 0 and len(operations) == 62 and "vigenere_decode" in operations


class TestCLIThreatIntel:
    """`crowdsentinel ti`: the CLI side of get_enrichment_status and set_threat_intel_key (CLI/MCP
    parity). A key is read from stdin, checked, stored privately and never printed."""

    KEY = "x" * 64  # an obviously fake key

    @pytest.fixture(autouse=True)
    def _isolated_keys(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CROWDSENTINEL_TI_KEYS_FILE", str(tmp_path / "threat_intel.env"))
        for var in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "THREATFOX_API_KEY"):
            monkeypatch.delenv(var, raising=False)

    @staticmethod
    def _in_process(argv, stdin, monkeypatch, capsys):
        """main() in this process, so the key check can be replaced (run_cli is a subprocess)."""
        import io

        from src.cli.main import main

        monkeypatch.setattr(sys, "argv", ["crowdsentinel", *argv])
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        with pytest.raises(SystemExit) as done:
            main()
        captured = capsys.readouterr()
        return done.value.code, captured.out, captured.err

    def test_status_says_which_keys_are_missing_and_where_to_get_them(self):
        code, out, _ = run_cli("ti", "status")
        data = json.loads(out)
        assert code == 0 and data["providers"]["shodan_internetdb"]["key_set"]
        assert {r["provider"] for r in data["needs_api_keys"]} == {"virustotal", "abuseipdb", "threatfox"}

    def test_set_key_reads_stdin_stores_the_key_and_never_prints_it(self, monkeypatch, capsys):
        from src.clients.common import ti_providers

        monkeypatch.setattr(ti_providers, "_check_key", lambda pid, key: (True, "VirusTotal accepted the key"))
        code, out, err = self._in_process(["ti", "set-key", "vt", "--key-stdin"], self.KEY + "\n", monkeypatch, capsys)
        data = json.loads(out)
        assert code == 0 and data["stored"] and data["provider"] == "virustotal"
        assert self.KEY not in out + err
        assert ti_providers._read_keys(ti_providers.keys_file())["VIRUSTOTAL_API_KEY"] == self.KEY

    def test_a_rejected_key_exits_2_and_is_not_stored(self, monkeypatch, capsys):
        from src.clients.common import ti_providers

        monkeypatch.setattr(
            ti_providers, "_check_key", lambda pid, key: (False, "VirusTotal rejected the key (HTTP 401)")
        )
        code, out, _ = self._in_process(["ti", "set-key", "virustotal", "--key-stdin"], self.KEY, monkeypatch, capsys)
        assert code == 2 and "401" in json.loads(out)["error"]
        assert not ti_providers.keys_file().exists()
