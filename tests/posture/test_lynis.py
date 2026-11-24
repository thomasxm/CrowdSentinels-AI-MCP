"""The lynis layer (src/posture/lynis.py, src/posture/scanners/lynis.py, collect_lynis.yml)."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.posture import lynis as layer
from src.posture.errors import ToolStoreError
from src.posture.scanners import lynis

REPORT = b"""# Lynis Report
report_version_major=1
lynis_version=3.1.7
warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|
suggestion[]=AUTH-9230|Configure password hashing rounds in /etc/login.defs|-|-|
suggestion[]=AUTH-9230|Configure password hashing rounds in /etc/login.defs|-|-|
suggestion[]=KRNL-6000|One or more sysctl values differ from the scan profile|sysctl key fs.suid_dumpable|-|
suggestion[]=KRNL-6000|Another kernel suggestion|-|-|
suggestion[]=bad id|ignored|-|-|
suggestion[]=FILE-6310|
warning[]=../X-1|ignored|
hardening_index=59
hardening_index=900
report_datetime_end=2026-11-14 19:10:00
"""


def test_parse_reads_the_tests_a_run_executed():
    assert lynis.parse(b"tests_executed=KRNL-6000|bad|AUTH-9230|\n")["executed"] == {"KRNL-6000", "AUTH-9230"}
    assert lynis.parse(REPORT)["executed"] is None


def test_parse_keeps_well_formed_items_and_the_end_marker():
    report = lynis.parse(REPORT)
    assert report["finished"] and report["version"] == "3.1.7" and report["hardening_index"] == 59
    assert [(i["kind"], i["test"]) for i in report["items"]] == [
        ("warning", "PKGS-7392"), ("suggestion", "AUTH-9230"), ("suggestion", "AUTH-9230"),
        ("suggestion", "KRNL-6000"), ("suggestion", "KRNL-6000"),
    ]  # fmt: skip
    assert report["items"][3]["details"] == "sysctl key fs.suid_dumpable" and report["items"][0]["details"] == ""
    assert not lynis.parse(REPORT.replace(b"report_datetime_end", b"x"))["finished"]
    with pytest.raises(lynis.LynisError):
        lynis.parse(b"x" * (lynis.MAX_REPORT_BYTES + 1))


def test_findings_are_stable_distinct_and_deduplicated():
    found = lynis.findings("h1", lynis.parse(REPORT)["items"])
    ids = [f["rule"]["id"] for f in found]
    assert len(ids) == 4 and len(set(ids)) == 4, "the repeated AUTH-9230 line is one finding; two KRNL-6000 are two"
    assert all(i.startswith(("lynis.PKGS-7392:", "lynis.AUTH-9230:", "lynis.KRNL-6000:")) for i in ids)
    assert found[0]["rule"]["severity"] == "medium" and {f["rule"]["severity"] for f in found[1:]} == {"low"}
    assert ids == [f["rule"]["id"] for f in lynis.findings("h1", lynis.parse(REPORT)["items"])], "stable across runs"


def test_findings_carry_lyniss_own_advice_and_its_control_page():
    items = [{"kind": "suggestion", "test": "SSH-7408", "message": "Consider hardening SSH", "details": "MaxAuthTries",
              "solution": "Set MaxAuthTries to 3"},
             {"kind": "suggestion", "test": "AUTH-9230", "message": "x", "details": "", "solution": "-"}]  # fmt: skip
    first, second = lynis.findings("h1", items)
    assert first["advice"] == "Set MaxAuthTries to 3" and "advice" not in second
    assert first["rule"]["reference"] == "https://cisofy.com/lynis/controls/SSH-7408/"


class TestLayer:
    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                          connection=None) for n in names)  # fmt: skip

    def _run(self, monkeypatch, report: bytes | None, fetch: dict | None, installed=True, run: int = 1, uid="0"):
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext
        from src.posture.toolstore.lockfile import ContentPack

        ctx = ServiceContext.from_env()
        run_id = f"20261114T00000{run}Z-0000abcd"
        seen = {}
        pack = ContentPack(version="3.1.7", license="GPL-3.0", url="https://example.invalid/3.1.7.tar.gz",
                           sha256="a" * 64, root="lynis-3.1.7", pinned="lock-time")  # fmt: skip

        class Store:
            lock = type("Lock", (), {"content": {"lynis": pack}})()

            def archive_bytes(self, content_id):
                if not installed:
                    raise ToolStoreError("lynis 3.1.7 is not installed (`posture tools install lynis`)")
                return b"verified archive bytes"

        def fake_run(context, selection, playbook, hosts, actor, extravars, inputs=None):
            assert playbook == "collect_lynis.yml"
            seen.update(extravars=extravars, inputs=inputs)
            if report is not None:
                folder = context.home.runs_dir / run_id / "collected" / "h1"
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "report.dat").write_bytes(report)
            outputs = {"h1": {"audit": {"rc": 0, "stderr": "lynis stopped"}, "uid": {"stdout": uid, "rc": 0},
                              **({"fetch": fetch} if fetch else {})}}  # fmt: skip
            return RunOutcome(run_id, playbook, "successful", 0, (HostResult("h1", "ok"),), (), outputs), None

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        monkeypatch.setattr(layer, "content_store", lambda c: Store())
        _, warning, rows, ingested = layer.scan_lynis(ctx, None, self._hosts("h1"), "tester")
        assert not (ctx.home.runs_dir / run_id / "collected").exists(), "the fetched report is removed"
        return rows[0], ingested, seen

    def test_a_finished_report_is_complete_and_retires(self, configured_home, monkeypatch):
        row, ingested, seen = self._run(monkeypatch, REPORT, {"failed": False})
        assert seen["inputs"] == {"lynis.tar.gz": b"verified archive bytes"}, "the verified bytes, as a run input"
        assert seen["extravars"]["posture_collect_lynis_root"] == "lynis-3.1.7"
        assert row["status"] == "scanned" and row["detail"] == "1 warnings, 3 suggestions, hardening index 59"
        assert ingested["lynis"]["counts"]["new"] == 4
        fewer = REPORT.replace(b"suggestion[]=KRNL-6000|Another kernel suggestion|-|-|\n", b"")
        _, ingested, _ = self._run(monkeypatch, fewer, {"failed": False}, run=2)
        assert ingested["lynis"]["counts"]["fixed"] == 1

    def test_a_run_without_root_skips_tests_so_it_retires_nothing(self, configured_home, monkeypatch):
        self._run(monkeypatch, REPORT, {"failed": False})
        fewer = REPORT.replace(b"suggestion[]=KRNL-6000|Another kernel suggestion|-|-|\n", b"")
        row, ingested, _ = self._run(monkeypatch, fewer, {"failed": False}, run=2, uid="1001")
        assert row["status"] == "partial" and "--pentest" in row["detail"] and ingested["lynis"]["counts"]["fixed"] == 0

    def test_a_run_without_root_closes_what_its_own_tests_no_longer_see(self, configured_home, monkeypatch):
        """Onboarded hosts are scanned without root (--pentest): a warning that clears there must close."""
        ran = b"tests_executed=PKGS-7392|AUTH-9230|KRNL-6000|\n"
        self._run(monkeypatch, ran + REPORT, {"failed": False}, uid="1001")
        fewer = REPORT.replace(b"suggestion[]=KRNL-6000|Another kernel suggestion|-|-|\n", b"")
        row, ingested, _ = self._run(monkeypatch, ran + fewer, {"failed": False}, run=2, uid="1001")
        assert row["status"] == "scanned" and ingested["lynis"]["counts"]["fixed"] == 1

    def test_a_run_without_root_never_closes_a_finding_of_a_test_it_skipped(self, configured_home, monkeypatch):
        self._run(monkeypatch, REPORT, {"failed": False})  # as root: every test, KRNL-6000 among them
        skipped = b"tests_executed=PKGS-7392|AUTH-9230|\n" + REPORT.replace(
            b"suggestion[]=KRNL-6000|Another kernel suggestion|-|-|\n", b"")  # fmt: skip
        row, ingested, _ = self._run(monkeypatch, skipped, {"failed": False}, run=2, uid="1001")
        assert row["status"] == "scanned" and "only a root run may close kept open" in row["detail"]
        assert ingested["lynis"]["counts"]["fixed"] == 0

    def test_a_test_that_runs_without_root_but_sees_nothing_never_closes_a_root_finding(
        self, configured_home, monkeypatch
    ):
        """sshd -T prints nothing to an ordinary account: SSH-7408 runs and finds no setting. A warning
        a run without root raised still closes when it clears."""
        ssh = b"suggestion[]=SSH-7408|Consider hardening SSH configuration|MaxAuthTries (6 --> 3)|-|\n"
        reboot = b"warning[]=KRNL-5830|Reboot of system is most likely needed|-|-|\n"
        self._run(monkeypatch, REPORT + ssh, {"failed": False})  # as root, before onboarding
        ran = b"tests_executed=PKGS-7392|AUTH-9230|KRNL-6000|KRNL-5830|SSH-7408|\n"
        self._run(monkeypatch, ran + REPORT + reboot, {"failed": False}, run=2, uid="1001")  # onboarded: no root
        row, ingested, _ = self._run(monkeypatch, ran + REPORT, {"failed": False}, run=3, uid="1001")  # rebooted
        assert row["status"] == "scanned" and ingested["lynis"]["counts"]["fixed"] == 1, "the reboot warning closes"
        row, ingested, _ = self._run(monkeypatch, REPORT, {"failed": False}, run=4)  # as root again
        assert ingested["lynis"]["counts"]["fixed"] == 1, "the SSH finding closes only from a root run"

    def test_through_the_store_a_root_finding_seen_the_same_without_root_closes_once_fixed(
        self, configured_home, monkeypatch
    ):
        """KRNL-5830 raised by a root scan before onboarding: runs without root see it the same, so they
        take it over and close it after the reboot (the store keeps titles under posture.untrusted)."""
        from src.posture import lynis as layer
        from src.posture.findings.store import Filters, FindingsStore
        from src.posture.service import ServiceContext

        reboot = b"warning[]=KRNL-5830|Reboot of system is most likely needed|-|-|\n"
        ran = b"tests_executed=PKGS-7392|AUTH-9230|KRNL-6000|KRNL-5830|\n"
        self._run(monkeypatch, REPORT + reboot, {"failed": False})  # as root
        self._run(monkeypatch, ran + REPORT + reboot, {"failed": False}, run=2, uid="1001")  # the same, without root
        ctx = ServiceContext.from_env()
        tenant = layer.load_posture_config(ctx.home).config.tenant
        stored = FindingsStore(ctx.home.findings_db).query(tenant, Filters(hosts=("h1",), limit=50))["findings"]
        krnl = next(f for f in stored if f["rule"]["id"].startswith("lynis.KRNL-5830"))
        assert krnl["rule"]["ruleset"] == "lynis", "taken over by the run that saw it the same"
        assert layer._stored(krnl, "title").startswith("Lynis KRNL-5830: Reboot")
        row, ingested, _ = self._run(monkeypatch, ran + REPORT, {"failed": False}, run=3, uid="1001")  # rebooted
        assert row["status"] == "scanned" and ingested["lynis"]["counts"]["fixed"] == 1

    def test_a_root_finding_seen_less_without_root_keeps_the_root_view_run_after_run(
        self, configured_home, monkeypatch
    ):
        """KRNL-6000 as root names two keys, one only root may read: runs without root that see one key
        never take it over, however many there are (the stored title stays root's)."""
        from src.posture import lynis as layer
        from src.posture.findings.store import Filters, FindingsStore
        from src.posture.service import ServiceContext

        both = b"details[]=KRNL-6000|kernel.sysrq|176|\ndetails[]=KRNL-6000|net.core.bpf_jit_harden|0|\n"
        one = b"details[]=KRNL-6000|kernel.sysrq|176|\n"
        ran = b"tests_executed=PKGS-7392|AUTH-9230|KRNL-6000|\n"
        self._run(monkeypatch, REPORT + both, {"failed": False})  # as root
        for run in (2, 3):
            self._run(monkeypatch, ran + REPORT + one, {"failed": False}, run=run, uid="1001")
        ctx = ServiceContext.from_env()
        tenant = layer.load_posture_config(ctx.home).config.tenant
        stored = FindingsStore(ctx.home.findings_db).query(tenant, Filters(hosts=("h1",), limit=50))["findings"]
        assert {f["rule"]["ruleset"] for f in stored if f["rule"]["id"].startswith("lynis.KRNL-6000")} == {
            lynis.ROOT_RULESET
        }

    def test_an_unfinished_report_is_partial(self, configured_home, monkeypatch):
        row, _, _ = self._run(monkeypatch, REPORT.replace(b"report_datetime_end", b"x"), {"failed": False})
        assert row["status"] == "partial" and "did not finish" in row["detail"]

    @pytest.mark.parametrize("fetch", [{"failed": True}, None], ids=["failed-fetch-leftover", "no-fetch"])
    def test_a_report_from_a_failed_fetch_is_never_used(self, configured_home, monkeypatch, fetch):
        row, ingested, _ = self._run(monkeypatch, REPORT, fetch)
        assert row["status"] == "failed" and ingested == {}

    def test_not_installed_runs_nothing(self, configured_home, monkeypatch):
        row, ingested, seen = self._run(monkeypatch, REPORT, {"failed": False}, installed=False)
        assert row["status"] == "not_run" and "inputs" not in seen and ingested == {}


def test_the_playbook_cleans_up_and_never_escalates():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_lynis.yml").read_text()
    )[0]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    uid, block = play["tasks"]
    assert uid["name"] == "collect: uid" and uid["ansible.builtin.command"]["argv"] == ["id", "-u"]
    assert block["block"][0]["ansible.builtin.tempfile"]["state"] == "directory"
    assert block["always"][0]["ansible.builtin.file"] == {"path": "{{ posture_tmp.path }}", "state": "absent"}
    audit = next(t for t in block["block"] if t["name"] == "collect: audit")["ansible.builtin.command"]["argv"]
    assert audit[:2] == ["sh", "./lynis"] and "become" not in str(play)
    mode = next(a for a in audit if "pentest" in a)
    assert mode == "{{ '--quick' if (posture_uid.stdout | default('')) == '0' else '--pentest' }}", "full only as root"
    assert "become" not in str(play)


def test_what_a_test_found_is_kept_with_its_finding():
    report = lynis.parse(REPORT.replace(b"hardening_index=59", b"details[]=AUTH-9230|login.defs|desc:hashing rounds;"
                                        b"field:SHA_CRYPT_MIN_ROUNDS;prefval:5000;value:0;\n"
                                        b"details[]=nonsense\nhardening_index=59"))  # fmt: skip
    (finding,) = [f for f in lynis.findings("h1", report["items"]) if "AUTH-9230" in f["title"]]
    assert "SHA_CRYPT_MIN_ROUNDS: 0 (expected 5000)" in finding["title"]


def test_a_root_finding_stays_a_root_finding_when_a_run_without_root_sees_it_again():
    """FILE-7524 covers /etc/crontab (anyone may stat it) and /root/.ssh (only root): seeing it again
    without root must not let a later run without root close it."""
    from src.posture import lynis as layer

    held = [{"rule": {"id": "lynis.FILE-7524:abcd1234", "ruleset": lynis.ROOT_RULESET, "name": "n", "severity": "low"},
             "title": "Lynis FILE-7524: x", "untrusted": {"advice": "restrict"}},
            {"rule": {"id": "lynis.KRNL-6000:abcd1234", "ruleset": lynis.ROOT_RULESET, "name": "k", "severity": "low"},
             "title": "Lynis KRNL-6000: y"}]  # fmt: skip
    found = [{"rule": {"id": "lynis.FILE-7524:abcd1234", "ruleset": "lynis"},
              "title": "Lynis FILE-7524: x (/etc/crontab)"},
             {"rule": {"id": "lynis.KRNL-6000:abcd1234", "ruleset": "lynis"}, "title": "Lynis KRNL-6000: y"}]  # fmt: skip
    sticky = layer._sticky(found, held)
    assert sticky[0]["rule"]["ruleset"] == lynis.ROOT_RULESET, "it sees less than root did: only a root run closes it"
    assert sticky[1]["rule"]["ruleset"] == "lynis", "it sees exactly what root did: it may close it (a reboot)"
    host = type("H", (), {"host_id": "h1"})()
    (carried,) = layer._carried(host, held, frozenset({"FILE-7524", "KRNL-6000"}), {"lynis.FILE-7524:abcd1234"})
    assert carried["title"].endswith(layer.CARRIED) and carried["rule"]["id"] == "lynis.KRNL-6000:abcd1234"
    again = layer._carried(host, [{**held[1], "title": carried["title"]}], frozenset(), set())[0]["title"]
    assert again.count(layer.CARRIED) == 1, "never stacked"
