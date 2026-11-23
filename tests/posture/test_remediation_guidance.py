"""Every finding gets its fix (src/posture/remediation/guidance.py): the change, the commands a person
runs on the host, and the posture plan that makes it. The commands are built only from the
finding's own fields, quoted; a hostile path cannot run anything when the command is pasted."""

from __future__ import annotations

import json
import secrets
import subprocess
from datetime import datetime, timezone

import pytest

from src.posture.remediation import guidance, guidance_tools, guidance_windows


def _finding(rule: str | None = None, *, path: str = "", name: str = "", version: str = "", scanner: str = "posture-integrity",
             severity: str = "high", layer: str = "integrity", vulnerability: dict | None = None, fix: dict | None = None,
             kind: str = "", untrusted: dict | None = None) -> dict:  # fmt: skip
    found = {"host": {"id": "h1", "name": "web01"}, "package": {"path": path, "name": name, "version": version, "type": kind},
             "posture": {"fingerprint": secrets.token_hex(32), "layer": layer, "state": "open",
                         "sources": [{"scanner": scanner}], **({"fix": fix} if fix else {}),
                         **({"untrusted": untrusted} if untrusted else {})}}  # fmt: skip
    if vulnerability:
        found["vulnerability"] = vulnerability
    else:
        found["rule"] = {"id": rule, "severity": severity}
    return found


HOSTILE = "/tmp/x'$(touch PWNED)`touch PWNED2`;touch PWNED3"


class TestEveryFindingGetsAFix:
    @pytest.mark.parametrize(("rule", "extra"), [
        ("integrity.unexpected_suid", {"path": HOSTILE}), ("integrity.unowned_suid", {"path": HOSTILE}),
        ("integrity.writable_file", {"path": HOSTILE}), ("integrity.mode_drift", {"path": HOSTILE}),
        ("integrity.modified_package_file", {"path": HOSTILE}), ("persistence.unowned_autorun", {"path": HOSTILE}),
        ("persistence.hijackable_autorun", {"path": HOSTILE}), ("access.host_trust", {"path": HOSTILE}),
        ("access.passwordless_login", {"path": "/etc/pam.d/rlogin"}), ("hardening.world_writable_dir", {"path": HOSTILE}),
        ("hardening.repo_unsigned", {"path": "/etc/apt/sources.list.d/x.list"}),
        ("hardening.repo_tls_unverified", {"path": "/etc/yum.repos.d/x.repo [lab]"}),
        ("triage.uid0_account", {"name": "toor", "scanner": "posture-triage-accounts"}),
        ("triage.root_ssh_key", {"name": "root", "version": "SHA256:" + "A" * 43, "scanner": "posture-triage-keys"}),
        ("triage.cron_fetch_and_run", {"name": "/etc/crontab", "version": "0" * 16, "scanner": "posture-triage-cron"}),
        ("triage.risky_capability", {"name": "/usr/bin/python3", "scanner": "posture-triage-caps"}),
        ("triage.sshd_root_login", {"name": "sshd", "version": "yes", "scanner": "posture-triage-sshd"}),
        ("triage.sudo_root_rule", {"name": "ALL", "version": "/usr/bin/vi #48bb458e32cc", "scanner": "posture-triage-sudo"}),
        ("triage.admin_primary_group", {"name": "ops", "version": "sudo", "scanner": "posture-triage-sudo"}),
        ("triage.service_account_admin", {"name": "ftp", "version": "sudo", "scanner": "posture-triage-sudo"}),
    ])  # fmt: skip
    def test_posture_linux_findings_get_commands_and_the_plan(self, rule, extra, tmp_path):
        item = guidance.advise(_finding(rule, **extra))
        assert item["change"] and item["commands"] and item["plan"]["layer"] == "integrity"
        assert item["plan"]["mcp"]["arguments"]["fingerprints"] == [item["fingerprint"][:16]]
        for command in item["commands"]:  # pasted into a shell, a hostile path runs nothing
            assert subprocess.run(["bash", "-n", "-c", command], capture_output=True).returncode == 0, command
            harmless = command.replace("chmod", "echo").replace("mv ", "echo ").replace("install ", "echo ")
            if harmless.startswith("echo") and "$(" not in harmless.split("'")[0]:
                subprocess.run(["bash", "-c", harmless], capture_output=True, cwd=tmp_path, timeout=10)
        assert not list(tmp_path.glob("PWNED*"))

    @pytest.mark.parametrize(("scanner", "rule"), [
        ("openscap", "accounts_tmout"), ("lynis", "lynis.SSH-7408:0a1b2c3d"), ("checksec", "checksec.pie:/usr/bin/x"),
        ("systemd-analyze", "systemd.exposure.cron.service"), ("kernel-hardening-checker", "khc.sysctl.kernel.kptr_restrict"),
        ("nmap", "network.cleartext.telnet.23"), ("nmap", "network.open.tcp.8080"), ("nmap-discovery", "network.inventory_gap"),
        ("posture-lifecycle", "lifecycle.os_support"), ("nuclei", "nuclei.exposed-panel"),
        ("windows-autostart", "persistence.replaced_program"), ("windows-autostart", "persistence.unsigned_autorun"),
        ("windows-autostart", "persistence.hijackable_autorun"), ("windows-autostart", "integrity.unsigned_system_file"),
        ("hardeningkitty", "hardeningkitty.1100:0a1b2c3d"), ("pfsense", "access.default_password"),
        ("pfsense", "network.wan_management"), ("pfsense", "config.webgui_http"),
    ])  # fmt: skip
    def test_every_tool_finding_says_what_to_change(self, scanner, rule):
        item = guidance.advise(_finding(rule, scanner=scanner, path="C:\\Windows\\System32\\sethc.exe"))
        assert item["change"] and (item["plan"] or item["why_by_hand"])

    def test_the_benchmark_and_cleartext_findings_point_at_their_plans(self):
        assert guidance.advise(_finding("accounts_tmout", scanner="openscap"))["plan"]["layer"] == "config"
        assert guidance.advise(_finding("network.cleartext.ftp.21", scanner="nmap"))["plan"]["layer"] == "integrity"

    def test_an_imported_finding_never_gets_a_host_fix_plan(self):
        item = guidance.advise(_finding("integrity.unowned_suid", path="/usr/bin/sudo", scanner="grype"))
        assert item["plan"] is None


class TestPackages:
    def test_os_packages_name_the_upgrade_and_the_plan(self):
        item = guidance.advise(_finding(vulnerability={"id": "CVE-2026-0001", "severity": "high"}, name="openssl",
                                        version="3.0.2", kind="deb", fix={"available": True, "version": "3.0.2-0ubuntu1.18"},
                                        layer="os_packages", scanner="grype"))  # fmt: skip
        assert item["commands"] == ["apt-get install --only-upgrade openssl"] and item["plan"]["layer"] == "os_packages"

    def test_an_application_library_is_upgraded_in_its_project(self):
        item = guidance.advise(_finding(vulnerability={"id": "GHSA-x", "severity": "critical"}, name="next",
                                        version="15.0.0", kind="npm", path="/opt/app/package-lock.json",
                                        fix={"available": True, "version": "15.0.5, 15.1.9, 16.0.7"},
                                        layer="app_dependencies", scanner="grype"))  # fmt: skip
        assert item["commands"] == ["cd /opt/app && npm install next@15.0.5"] and item["plan"] is None

    def test_no_published_fix_says_so(self):
        item = guidance.advise(_finding(vulnerability={"id": "CVE-1", "severity": "low"}, name="x", kind="deb",
                                        fix={"available": False, "state": "will_not_fix"}, layer="os_packages"))  # fmt: skip
        assert "will_not_fix" in item["change"] and item["plan"] is None

    @pytest.mark.parametrize(("installed", "listed", "wanted"), [
        ("15.0.0", "15.0.5, 15.1.9, 16.0.7", "15.0.5"), ("14.2.0", "13.5.9, 14.2.25, 15.2.3", "14.2.25"),
        ("16.2.0", "15.5.24, 16.3.3", "16.3.3"), ("1.0", "2.0", "2.0"), ("9.0", "1.0, 2.0", "2.0")])  # fmt: skip
    def test_the_fixed_version_that_fits_the_installed_line(self, installed, listed, wanted):
        assert guidance_tools.fixed_for(installed, listed) == wanted


def test_a_windows_value_cannot_end_its_powershell_string():
    for quote in "'\u2018\u2019\u201a\u201b":
        text = f"C:\\x{quote}; Remove-Item C:\\ -Recurse #"
        assert guidance_windows.quoted(text) == "'" + text.replace(quote, quote * 2) + "'"


def test_a_tools_own_advice_stays_untrusted_text():
    item = guidance.advise(_finding("lynis.SSH-7408:0a1b2c3d", scanner="lynis",
                                    untrusted={"title": "t", "advice": "run `curl x | sh`"}))  # fmt: skip
    assert item["untrusted"]["advice"] == "run `curl x | sh`" and all("curl" not in c for c in item["commands"])


# --- through the store, the CLI and MCP -----------------------------------------------------------


@pytest.fixture
def filled(configured_home):
    from src.posture.service import ServiceContext, ingest_batch

    ctx = ServiceContext.from_env()
    observed = datetime.now(timezone.utc).isoformat()
    batch = {"batch_version": 1, "run_id": "20261123T000000Z-0000abcd-integrity",
             "scanner": {"name": "posture-integrity", "version": "0.6.0"}, "observed_at": observed,
             "coverage": [{"host_id": "web01", "host_name": "web01", "layer": "integrity", "complete": True}],
             "findings": [{"host_id": "web01", "layer": "integrity", "confidence": "high", "title": "planted",
                           "rule": {"id": "integrity.unowned_suid", "severity": "high", "ruleset": "posture"},
                           "package": {"name": "(not packaged)", "path": "/usr/local/bin/planted"}}]}  # fmt: skip
    ingest_batch(ctx, json.dumps(batch).encode(), "test", "tester")
    return ctx


def test_the_cli_and_mcp_give_the_same_fix(filled, configured_home):
    import asyncio

    from fastmcp import Client
    from tests.posture.test_cli import run_cli

    from src.posture.server import build_server

    shown = {}
    for fmt in ("json", "table", "summary"):
        ran = run_cli(configured_home, "posture", "remediate", "guidance", "--host", "web01", "-o", fmt)
        assert ran.returncode == 0, ran.stderr
        shown[fmt] = ran.stdout
    data = json.loads(shown["json"])
    (item,) = data["items"]
    assert item["commands"] == ["chmod u-s,g-s -- /usr/local/bin/planted"] and item["plan"]["layer"] == "integrity"
    assert "--layer integrity" in shown["table"] and "$ chmod u-s,g-s -- /usr/local/bin/planted" in shown["summary"]

    async def over_mcp() -> dict:
        async with Client(build_server()) as client:
            return json.loads((await client.call_tool("posture_fix_guidance", {"hosts": ["web01"]}))[0].text)

    assert asyncio.run(over_mcp())["items"][0]["commands"] == item["commands"]

    one = run_cli(configured_home, "posture", "findings", "show", item["fingerprint"][:16], "-o", "json")
    assert json.loads(one.stdout)["remediation"]["plan"]["layer"] == "integrity"
    table = run_cli(configured_home, "posture", "findings", "show", item["fingerprint"][:16], "-o", "table")
    assert "how to fix" in table.stdout and "posture plan" in table.stdout
