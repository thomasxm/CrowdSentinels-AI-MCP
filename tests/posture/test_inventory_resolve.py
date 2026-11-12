"""Inventory (via the real `ansible-inventory`) and selector resolution through the scope guard."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from src.posture.config.models import ScopeFile
from src.posture.inventory.ansible_source import InventoryError, load_inventory, parse_inventory_json
from src.posture.inventory.resolve import SelectorError, parse_selector, resolve
from src.posture.scope import ScopeGuard

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)


def _by_name(hosts):
    return {h.name: h for h in hosts}


class TestParseInventoryJson:
    def test_groups_are_transitive_and_vars_are_not_retained(self):
        data = {
            "_meta": {
                "hostvars": {
                    "web01.corp.example": {"ansible_host": "192.0.2.10", "ansible_password": "x"},
                    "app": {"ansible_host": "app.corp.example", "posture_asset_class": "server_general"},
                }
            },
            "all": {"children": ["ungrouped", "linux"]},
            "linux": {"children": ["web"], "hosts": ["app"]},
            "web": {"hosts": ["web01.corp.example"]},
        }
        hosts = _by_name(parse_inventory_json(data))
        web = hosts["web01.corp.example"]
        assert web.groups == ("linux", "web")
        assert web.addresses == ("192.0.2.10",)
        assert web.fqdn == "web01.corp.example"
        assert not hasattr(web, "vars")
        app = hosts["app"]
        assert app.fqdn == "app.corp.example"
        assert app.addresses == ()
        assert app.asset_class == "server_general"

    def test_explicit_identity_vars(self):
        data = {
            "_meta": {
                "hostvars": {
                    "n1": {
                        "posture_host_id": "uuid-1234",
                        "posture_fqdn": "N1.Corp.Example.",
                        "posture_addresses": ["192.0.2.81", "not-an-ip"],
                        "posture_ad_ou": "CN=n1,OU=Servers,DC=corp,DC=example",
                    }
                }
            },
            "all": {"children": ["ungrouped"]},
            "ungrouped": {"hosts": ["n1"]},
        }
        (host,) = parse_inventory_json(data)
        assert host.host_id == "uuid-1234"
        assert host.fqdn == "n1.corp.example"
        assert host.addresses == ("192.0.2.81",)
        assert host.ad_ou == "CN=n1,OU=Servers,DC=corp,DC=example"
        assert host.groups == ()


class TestLoadInventory:
    def test_real_ansible_inventory(self, inventory_file):
        hosts = _by_name(load_inventory((str(inventory_file),)))
        assert set(hosts) == {
            "web01.corp.example",
            "db01.corp.example",
            "plc01.corp.example",
            "ext01.example.net",
            "drift01.corp.example",
            "ws01.corp.example",
        }
        assert hosts["ws01.corp.example"].connection == "psrp"
        assert hosts["plc01.corp.example"].asset_class == "ot_ics"

    def test_missing_source_is_an_error(self, tmp_path):
        with pytest.raises(InventoryError, match="not found"):
            load_inventory((str(tmp_path / "nope.yml"),))

    def test_no_sources_is_an_error(self):
        with pytest.raises(InventoryError, match="no inventory sources"):
            load_inventory(())

    def test_broken_inventory_reports_ansible_error(self, tmp_path):
        bad = tmp_path / "bad.yml"
        bad.write_text("all:\n  hosts: [this is: not valid\n")
        with pytest.raises(InventoryError):
            load_inventory((str(bad),))


class TestSelectors:
    @pytest.mark.parametrize("raw", ["all", "group:linux", "host:web01.corp.example", "host:192.0.2.10"])
    def test_valid(self, raw):
        assert parse_selector(raw).raw == raw

    @pytest.mark.parametrize("raw", ["", "web*", "group:", "group:../../etc", "host:a b", "group:linux;id", "tag:x"])
    def test_invalid(self, raw):
        with pytest.raises(SelectorError):
            parse_selector(raw)


class TestResolve:
    @pytest.fixture
    def hosts(self, inventory_file):
        return load_inventory((str(inventory_file),))

    def test_group_resolution_applies_scope(self, hosts, make_scope, now):
        guard = ScopeGuard(ScopeFile.model_validate(make_scope(now)), now=lambda: now)
        result = resolve(parse_selector("group:linux"), hosts, guard)
        assert [h.name for h in result.in_scope] == ["web01.corp.example"]
        refused = {r.host.name: r.reasons for r in result.refused}
        assert refused == {
            "db01.corp.example": ("excluded_cidr:192.0.2.128/25:192.0.2.200",),
            "plc01.corp.example": ("asset_class_excluded:ot_ics",),
            "ext01.example.net": ("not_included",),
            "drift01.corp.example": ("address_outside_include_cidrs:198.51.100.9",),
        }

    def test_without_scope_everything_is_refused(self, hosts, now):
        result = resolve(parse_selector("all"), hosts, ScopeGuard(None, now=lambda: now))
        assert result.in_scope == ()
        assert {r.reasons for r in result.refused} == {("scope_missing",)}

    def test_unknown_group_matches_nothing(self, hosts, make_scope, now):
        guard = ScopeGuard(ScopeFile.model_validate(make_scope(now)), now=lambda: now)
        result = resolve(parse_selector("group:nope"), hosts, guard)
        assert result.matched == 0 and result.in_scope == () and result.refused == ()

    def test_host_selector(self, hosts, make_scope, now):
        guard = ScopeGuard(ScopeFile.model_validate(make_scope(now)), now=lambda: now)
        result = resolve(parse_selector("host:ws01.corp.example"), hosts, guard)
        assert [h.name for h in result.in_scope] == ["ws01.corp.example"]


def test_inventory_fixture_path_exists(inventory_file):
    assert Path(inventory_file).is_file()
