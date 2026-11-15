"""The systemd layer (src/posture/systemd.py, src/posture/scanners/systemd.py, collect_systemd.yml)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.posture import systemd as layer
from src.posture.scanners import systemd

ANALYSED = [
    {"unit": "dbus.service", "exposure": "9.5", "predicate": "UNSAFE", "happy": ":-{"},
    {"unit": "ssh.service", "exposure": "9.6", "predicate": "UNSAFE", "happy": ":-{"},
    {"unit": "legacy.service", "exposure": "10.0", "predicate": "DANGEROUS", "happy": ":-{"},
    {"unit": "rescue.service", "exposure": "9.5", "predicate": "UNSAFE", "happy": ":-{"},
    {"unit": "chronyd.service", "exposure": "3.9", "predicate": "OK", "happy": ":-)"},
    {"unit": "../evil.service", "exposure": "9.9", "predicate": "UNSAFE"},
    {"unit": "x.service", "exposure": "eleven", "predicate": "UNSAFE"},
    {"unit": "y.service", "exposure": "12", "predicate": "UNSAFE"},
    {"unit": "z.service", "exposure": "9.9", "predicate": "SPOOKY"},
    {"unit": "not-a-service.socket", "exposure": "9.9", "predicate": "UNSAFE"},
    "a string",
]  # fmt: skip
RUNNING = """dbus.service   loaded active running D-Bus System Message Bus
ssh.service    loaded active running OpenBSD Secure Shell server
legacy.service loaded active running Something old
chronyd.service loaded active running chrony
;rm -rf.service loaded active running nope
"""


# systemd < 250 (Ubuntu 22.04: 249) has no --json: the plain table, as 249 prints it
TABLE = """UNIT                                 EXPOSURE PREDICATE HAPPY
dbus.service                              9.5 UNSAFE    \U0001f628
ssh.service                               9.6 UNSAFE    \U0001f628
legacy.service                           10.0 DANGEROUS \U0001f631
rescue.service                            9.5 UNSAFE    \U0001f628
chronyd.service                           3.9 OK        \U0001f642
"""
CLEAN = ANALYSED[:5]  # what a healthy host prints: every entry usable
CLEAN_RUNNING = "".join(line + "\n" for line in RUNNING.splitlines() if not line.startswith(";"))


def test_units_keeps_only_well_formed_scores_and_counts_the_rest():
    analysed, dropped = systemd.units(json.dumps(ANALYSED))
    assert [u["unit"] for u in analysed] == ["dbus.service", "ssh.service", "legacy.service", "rescue.service",
                                            "chronyd.service"]  # fmt: skip
    assert analysed[2] == {"unit": "legacy.service", "exposure": 10.0, "band": "DANGEROUS"} and dropped == 6
    assert systemd.units(json.dumps(CLEAN))[1] == 0
    escaped = [{"unit": "systemd-fsck@dev-disk-by\\x2duuid-1234.service", "exposure": "9.6", "predicate": "UNSAFE"}]
    assert systemd.units(json.dumps(escaped)) == ([{"unit": escaped[0]["unit"], "exposure": 9.6, "band": "UNSAFE"}], 0)
    for bad in ("not json", json.dumps({"unit": "x"})):
        with pytest.raises(systemd.SystemdError):
            systemd.units(bad)


def test_only_running_units_at_unsafe_or_worse_are_findings():
    active, unlisted = systemd.running(RUNNING)
    assert active == {"dbus.service", "ssh.service", "legacy.service", "chronyd.service"} and unlisted == 1
    found = {
        f["rule"]["id"]: f["rule"]["severity"]
        for f in systemd.findings("h1", systemd.units(json.dumps(ANALYSED))[0], active)
    }
    assert found == {"systemd.exposure.dbus.service": "low", "systemd.exposure.ssh.service": "low",
                     "systemd.exposure.legacy.service": "medium"}, "rescue is not running, chronyd is OK"  # fmt: skip
    assert systemd.version("systemd 255 (255.4-1ubuntu8.18)\n+PAM +AUDIT") == "255"


def _outputs(analysed=CLEAN, running=CLEAN_RUNNING, rc=0, stderr="", running_rc=0, version="252"):
    return {"version": {"stdout": f"systemd {version} ({version}.33-1~deb12u1)", "rc": 0},
            "security": {"stdout": json.dumps(analysed) if rc == 0 else "", "stderr": stderr, "rc": rc},
            "running": {"stdout": running, "rc": running_rc}}  # fmt: skip


def _old_outputs(table=TABLE, table_rc=0):
    """systemd 249: --json=short refused, the table collected instead."""
    out = _outputs(rc=1, stderr="systemd-analyze: unrecognized option '--json=short'", version="249")
    return {**out, "security_table": {"stdout": table, "rc": table_rc}}


def test_the_table_of_older_systemd_gives_the_same_units():
    found, dropped = systemd.units_table(TABLE)
    assert dropped == 0 and found == systemd.units(json.dumps(CLEAN))[0]
    odd = TABLE + "../evil.service 9.9 UNSAFE x\nx.service eleven UNSAFE x\nz.service 9.9 SPOOKY x\nshort\n"
    assert systemd.units_table(odd) == (found, 4)
    for bad in ("", "UNIT EXPOSURE\ndbus.service 9.5 UNSAFE", "something else entirely"):
        with pytest.raises(systemd.SystemdError):
            systemd.units_table(bad)


class TestLayer:
    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                          connection=None) for n in names)  # fmt: skip

    def _run(self, monkeypatch, outputs: dict, run: int = 1, unexpected=()):
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()

        def fake_run(context, selection, playbook, hosts, actor, extravars):
            assert playbook == "collect_systemd.yml" and extravars == {}
            results = tuple(HostResult(n, "ok") for n in outputs)
            return RunOutcome(
                f"20261114T00000{run}Z-0000abcd", playbook, "successful", 0, results, unexpected, outputs
            ), None

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        summary, warning, rows, ingested = layer.scan_systemd(ctx, None, self._hosts(*outputs), "tester")
        return ctx, {r["host"]: r for r in rows}, ingested, warning

    def test_running_unsafe_services_become_findings_and_retire(self, configured_home, monkeypatch):
        _, rows, ingested, warning = self._run(monkeypatch, {"h1": _outputs()})
        assert warning is None and rows["h1"]["status"] == "scanned" and rows["h1"]["findings"] == {"hardening": 3}
        assert rows["h1"]["detail"] == "5 services scored, 4 running, 3 running at UNSAFE or worse"
        assert ingested["systemd-analyze"]["counts"]["new"] == 3
        stopped = CLEAN_RUNNING.replace("legacy.service loaded active running Something old\n", "")
        _, rows, ingested, _ = self._run(monkeypatch, {"h1": _outputs(running=stopped)}, run=2)
        assert ingested["systemd-analyze"]["counts"]["fixed"] == 1, "complete coverage retires a stopped service"

    def test_a_host_without_usable_output_fails_without_coverage(self, configured_home, monkeypatch):
        _, rows, ingested, _ = self._run(
            monkeypatch, {"h1": _outputs(rc=1, stderr="Unknown option --json=short"), "h2": _outputs(analysed={"x": 1})}
        )
        assert rows["h1"]["status"] == "failed" and "Unknown option" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "failed" and ingested == {}

    @pytest.mark.parametrize(
        "outputs",
        [_outputs(running="", running_rc=1), _outputs(analysed=ANALYSED), _outputs(running=RUNNING)],
        ids=["running-not-listed", "unusable-unit-entries", "unusable-running-line"],
    )
    def test_anything_not_fully_judged_is_partial_and_retires_nothing(self, configured_home, monkeypatch, outputs):
        self._run(monkeypatch, {"h1": _outputs()})
        _, rows, ingested, _ = self._run(monkeypatch, {"h1": outputs}, run=2)
        assert rows["h1"]["status"] == "partial" and "partial:" in rows["h1"]["detail"]
        assert ingested["systemd-analyze"]["counts"]["fixed"] == 0

    def test_older_systemd_is_judged_from_its_table(self, configured_home, monkeypatch):
        _, rows, ingested, _ = self._run(monkeypatch, {"h1": _old_outputs(), "h2": _old_outputs(table_rc=1)})
        assert rows["h1"]["status"] == "scanned" and rows["h1"]["findings"] == {"hardening": 3}, rows["h1"]
        assert rows["h1"]["detail"].startswith("5 services scored, 4 running, 3 running at UNSAFE or worse")
        assert rows["h2"]["status"] == "failed" and "unrecognized option" in rows["h2"]["detail"]
        assert ingested["systemd-analyze"]["counts"]["new"] == 3

    def test_hosts_with_different_systemd_versions_are_ingested(self, configured_home, monkeypatch):
        _, rows, ingested, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs(version="255")})
        assert ingested["systemd-analyze"]["status"] == "ingested" and ingested["systemd-analyze"]["counts"]["new"] == 6
        assert layer._version({"252", "255"}) == "mixed" and layer._version({"255"}) == "255"

    def test_hosts_outside_the_selection_void_the_run(self, configured_home, monkeypatch):
        _, _, ingested, warning = self._run(monkeypatch, {"h1": _outputs()}, unexpected=("stranger",))
        assert "outside the selection" in warning and ingested == {}


def test_the_playbook_is_read_only_and_scope_pinned():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_systemd.yml").read_text()
    )[0]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    assert all(set(task) & {"ansible.builtin.command"} for task in play["tasks"])
    argvs = [task["ansible.builtin.command"]["argv"][:2] for task in play["tasks"]]
    assert argvs == [["systemd-analyze", "--version"], ["systemd-analyze", "security"], ["systemd-analyze", "security"],
                     ["systemctl", "list-units"]]  # fmt: skip
    table = next(t for t in play["tasks"] if t["name"] == "collect: security_table")
    assert table["when"] == "(posture_security.rc | default(1)) != 0", "only when --json=short was refused"
    assert not any(task.get("become") for task in play["tasks"])
