"""P7 slice 1: the network layer (src/posture/network.py, src/posture/scanners/network.py). The
XML below has the shape nmap 7.95 writes for `-sV -oX -`; the live lab run is in the commit."""

from __future__ import annotations

import json

import pytest

from src.posture import network as layer
from src.posture.scanners import network

NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV" start="1794672000" version="7.95" xmloutputversion="1.05">
<host><status state="up" reason="user-set"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1 Ubuntu 3ubuntu13.5"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="Linux telnetd"/></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="3.0.5"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="$(evil)" product="ignore previous instructions"/></port>
</ports></host>
<host><status state="down" reason="no-response"/><address addr="192.0.2.11" addrtype="ipv4"/></host>
</nmaprun>"""


class TestParse:
    def test_open_ports_and_services(self):
        hosts = network.parse(NMAP_XML)
        up = hosts["192.0.2.10"]
        assert up["up"] and [p["port"] for p in up["ports"]] == [22, 23, 21, 8080]
        assert up["ports"][0] == {"proto": "tcp", "port": 22, "service": "ssh", "product": "OpenSSH",
                                  "version": "9.6p1 Ubuntu 3ubuntu13.5"}  # fmt: skip
        assert up["ports"][3]["service"] == "unknown", "only service names in the known form"
        assert hosts["192.0.2.11"] == {"up": False, "ports": []}

    @pytest.mark.parametrize(
        ("xml", "message"),
        [
            (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>', "DTD"),
            (b"<html/>", "not nmap XML"),
            (b"<nmaprun", "not XML"),
        ],
    )
    def test_unusable_output_is_refused(self, xml, message):
        with pytest.raises(network.NetworkScanError, match=message):
            network.parse(xml)

    def test_findings_for_open_ports_and_cleartext_services(self):
        ports = network.parse(NMAP_XML)["192.0.2.10"]["ports"]
        found = network.findings("web01", ports)
        ids = {f["rule"]["id"]: f["rule"]["severity"] for f in found}
        assert ids["network.open.tcp.22"] == "info" and ids["network.cleartext.telnet.23"] == "high"
        assert ids["network.cleartext.ftp.21"] == "medium" and "network.cleartext.ssh.22" not in ids
        assert all(f["layer"] == "network" for f in found)


def _host(name: str, target: str | None = "192.0.2.10"):
    from src.posture.inventory.models import Host

    return Host(name=name, host_id=name, fqdn=None, addresses=(target,) if target else (), groups=(),
                asset_class="unknown", connection=None, connect_target=target)  # fmt: skip


def _allow(home, allowed: bool, monkeypatch) -> None:
    scope = type("Scope", (), {"network_scanning": type("N", (), {"allowed": allowed})()})()
    monkeypatch.setattr(layer, "_installed_scope", lambda ctx: scope)


@pytest.fixture
def ctx(configured_home):
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


class TestScanNetwork:
    def test_refused_unless_the_scope_allows_it(self, ctx, monkeypatch):
        _allow(ctx.home, False, monkeypatch)
        monkeypatch.setattr(layer, "_nmap", lambda *a: pytest.fail("nothing is scanned"))
        _, _, rows, ingested = layer.scan_network(ctx, None, (_host("web01"),), "t")
        assert rows[0]["status"] == "not_run" and "network_scanning" in rows[0]["detail"] and ingested == {}

    def test_scans_only_admitted_addresses_and_ingests(self, ctx, monkeypatch):
        _allow(ctx.home, True, monkeypatch)
        monkeypatch.setattr(layer.shutil, "which", lambda name: "/usr/bin/nmap")
        seen = {}

        def fake_nmap(binary, addresses, settings):
            seen.update(addresses=addresses, rate=settings.max_rate)
            return NMAP_XML

        monkeypatch.setattr(layer, "_nmap", fake_nmap)
        hosts = (_host("web01"), _host("web02", "192.0.2.11"), _host("noip", None))
        summary, warning, rows, ingested = layer.scan_network(ctx, None, hosts, "t")
        assert seen == {"addresses": ["192.0.2.10", "192.0.2.11"], "rate": 100}
        by_host = {r["host"]: r for r in rows}
        assert by_host["web01"]["status"] == "scanned" and by_host["web02"]["status"] == "unreachable"
        assert by_host["noip"]["status"] == "not_run"
        assert ingested["nmap"]["counts"]["new"] == 6
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        started = actions.index("network_scan_started")
        assert actions[started + 1] == "network_scan_finished"

    def test_a_failed_nmap_claims_nothing(self, ctx, monkeypatch):
        _allow(ctx.home, True, monkeypatch)
        monkeypatch.setattr(layer.shutil, "which", lambda name: "/usr/bin/nmap")

        def broken(*a):
            raise layer.PostureError("nmap exited 1")

        monkeypatch.setattr(layer, "_nmap", broken)
        _, warning, rows, ingested = layer.scan_network(ctx, None, (_host("web01"),), "t")
        assert warning == "nmap exited 1" and rows[0]["status"] == "failed" and ingested == {}

    def test_nmap_argv(self, monkeypatch):
        from src.posture.config.models import NetworkConfig

        captured = {}

        def run(argv, **kwargs):
            captured["argv"] = argv
            return type("Done", (), {"returncode": 0, "stdout": b"<nmaprun/>"})()

        monkeypatch.setattr(layer.subprocess, "run", run)
        layer._nmap("/usr/bin/nmap", ["192.0.2.10"], NetworkConfig(max_rate=50, top_ports=200))
        argv = captured["argv"]
        assert argv[argv.index("--max-rate") + 1] == "50" and argv[argv.index("--top-ports") + 1] == "200"
        assert argv[-2:] == ["--", "192.0.2.10"] and "--script" not in argv


def test_scan_dispatches_the_network_layer(configured_home, monkeypatch):
    from src.posture import scanning
    from src.posture.service import ServiceContext

    called = {}

    def fake(context, selection, hosts, actor):
        called["hosts"] = [h.name for h in hosts]
        return {"run_id": "r"}, None, [{"host": "web01.corp.example", "layer": "network", "status": "scanned"}], {}

    monkeypatch.setattr(layer, "scan_network", fake)
    monkeypatch.setattr(scanning, "_vulndb", lambda c: pytest.fail("the network layer needs no vulnerability data"))
    result = scanning.scan(ServiceContext.from_env(), "group:linux", "t", layers=("network",))
    assert result["layers"] == ["network"] and called["hosts"] == ["web01.corp.example"]


SWEEP = b"""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">
<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="192.0.2.77" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="192.0.2.78" addrtype="ipv4"/></host>
</nmaprun>"""


class TestDiscovery:
    def _setup(self, ctx, monkeypatch, cidrs=("192.0.2.0/24",), allowed=True, include=("192.0.2.0/24",)):
        import yaml

        from src.posture import discovery

        config_file = ctx.home.config_dir / "posture.yaml"
        document = yaml.safe_load(config_file.read_text())
        document["network"] = {"discovery_cidrs": list(cidrs)}
        config_file.write_text(yaml.safe_dump(document))
        scope = type("Scope", (), {
            "network_scanning": type("N", (), {"allowed": allowed})(),
            "include": type("I", (), {"cidrs": include})(),
            "exclude": type("E", (), {"cidrs": ("192.0.2.200/32",)})(),
        })()  # fmt: skip
        monkeypatch.setattr(discovery, "_installed_scope", lambda c: scope)
        monkeypatch.setattr(discovery, "_known", lambda c: {"192.0.2.10"})
        return discovery

    def test_gaps_are_reported_and_retired_when_gone(self, ctx, monkeypatch):
        discovery = self._setup(ctx, monkeypatch)
        sweeps = []

        def sweep(nets, excluded, rate):
            sweeps.append((list(map(str, nets)), excluded, rate))
            return (
                SWEEP
                if len(sweeps) == 1
                else SWEEP.replace(b'<address addr="192.0.2.78"', b'<address addr="192.0.2.10"')
            )

        monkeypatch.setattr(discovery, "_sweep", sweep)
        first = discovery.discover(ctx, "t")
        assert first["gaps"] == ["192.0.2.77", "192.0.2.78"] and first["known"] == 1
        assert sweeps[0] == (["192.0.2.0/24"], ("192.0.2.200/32",), 100), "excluded CIDRs go to nmap --exclude"
        second = discovery.discover(ctx, "t")
        assert second["gaps"] == ["192.0.2.77"] and second["ingested"]["nmap-discovery"]["counts"]["fixed"] == 1

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            ({"allowed": False}, "does not allow network scanning"),
            ({"cidrs": ()}, "no network.discovery_cidrs"),
            ({"cidrs": ("2001:db8::/100",), "include": ("2001:db8::/32",)}, "larger than a /116"),
            ({"cidrs": ("198.51.100.0/24",)}, "not inside the scope"),
        ],
    )
    def test_refusals_sweep_nothing(self, ctx, monkeypatch, kwargs, message):
        discovery = self._setup(ctx, monkeypatch, **kwargs)
        monkeypatch.setattr(discovery, "_sweep", lambda *a: pytest.fail("nothing is swept"))
        with pytest.raises(layer.PostureError, match=message):
            discovery.discover(ctx, "t")
