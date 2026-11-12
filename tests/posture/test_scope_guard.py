"""Scope guard: rules of engagement are enforced on the target Ansible would connect to, fail closed."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from src.posture.config.models import ScopeFile
from src.posture.inventory.models import Host
from src.posture.net import dn_under, parse_dn
from src.posture.scope import ScopeGuard, ScopeStatus

SERVERS_OU = "OU=Servers,DC=corp,DC=example"


def _host(
    name: str,
    addresses=(),
    fqdn=None,
    asset_class="unknown",
    ad_ou=None,
    connect_name=None,
    resolved=(),
) -> Host:
    """`addresses` are inventory addresses (an IP connect target comes first); a hostname connect
    target goes in `connect_name`, with its DNS answers in `resolved`."""
    return Host(
        name=name,
        host_id=name,
        fqdn=fqdn,
        addresses=tuple(addresses),
        groups=(),
        asset_class=asset_class,
        connection=None,
        ad_ou=ad_ou,
        connect_name=connect_name,
        resolved_addresses=tuple(resolved),
    )


@pytest.fixture
def guard(make_scope, now):
    def build(**overrides):
        return ScopeGuard(ScopeFile.model_validate(make_scope(now, **overrides)), now=lambda: now)

    return build


WEB01 = _host("web01.corp.example", ["192.0.2.10"], "web01.corp.example")


class TestStatus:
    def test_missing_scope_refuses_everything(self, now):
        guard = ScopeGuard(None, now=lambda: now)
        assert guard.status() is ScopeStatus.MISSING
        assert guard.check(WEB01).reasons == ("scope_missing",)

    def test_expired_scope_refuses(self, guard, now):
        g = guard(valid_from=(now - timedelta(days=10)).isoformat(), valid_until=(now - timedelta(days=1)).isoformat())
        assert g.status() is ScopeStatus.EXPIRED
        assert g.check(WEB01).reasons == ("scope_expired",)

    def test_not_yet_valid_scope_refuses(self, guard, now):
        g = guard(valid_from=(now + timedelta(days=1)).isoformat(), valid_until=(now + timedelta(days=9)).isoformat())
        assert g.status() is ScopeStatus.NOT_YET_VALID
        assert g.check(WEB01).reasons == ("scope_not_yet_valid",)

    def test_active_scope_allows_included_host(self, guard):
        decision = guard().check(WEB01)
        assert decision.allowed, decision.reasons
        assert decision.matched == ("cidr:192.0.2.0/24", "fqdn_suffix:corp.example")


class TestPerimeterAndConnectTarget:
    def test_ip_target_inside_include_cidr(self, guard):
        assert guard().check(_host("192.0.2.15", ["192.0.2.15"])).allowed

    def test_hostname_target_under_suffix_that_resolved_inside_cidrs(self, guard):
        host = _host("app01", fqdn="app01.corp.example", connect_name="app01.corp.example", resolved=["192.0.2.77"])
        assert guard().check(host).allowed

    def test_hostname_target_that_did_not_resolve_is_refused(self, guard):
        host = _host("app01", fqdn="app01.corp.example", connect_name="app01.corp.example")
        assert guard().check(host).reasons == ("connect_name_unresolved:app01.corp.example",)

    def test_suffix_match_respects_label_boundary(self, guard):
        host = _host("x", fqdn="evilcorp.example", connect_name="evilcorp.example", resolved=["198.51.100.3"])
        assert guard().check(host).reasons == ("not_included",)

    def test_host_matching_nothing_is_not_included(self, guard):
        assert guard().check(_host("ext01.example.net", ["198.51.100.7"], "ext01.example.net")).reasons == (
            "not_included",
        )

    def test_included_name_with_address_outside_include_cidrs(self, guard):
        host = _host("drift01.corp.example", ["198.51.100.9"], "drift01.corp.example")
        assert guard().check(host).reasons == ("address_outside_include_cidrs:198.51.100.9",)

    def test_cidr_only_scope_checks_where_a_hostname_target_resolves(self, guard):
        g = guard(include={"cidrs": ["192.0.2.0/24"]})
        hijacked = _host("h1", ["192.0.2.5"], connect_name="evil.attacker.example", resolved=["203.0.113.66"])
        assert g.check(hijacked).reasons == ("address_outside_include_cidrs:203.0.113.66",)
        unresolved = _host("h2", ["192.0.2.5"], connect_name="evil.attacker.example")
        assert g.check(unresolved).reasons == ("connect_name_unresolved:evil.attacker.example",)

    def test_single_label_target_is_not_under_any_suffix(self, guard):
        host = _host("h3", ["192.0.2.5"], "h3.corp.example", connect_name="localhost", resolved=["127.0.0.1"])
        reasons = guard().check(host).reasons
        assert "connect_name_outside_include_suffixes:localhost" in reasons
        assert "address_outside_include_cidrs:127.0.0.1" in reasons

    def test_suffix_only_scope_cannot_verify_a_bare_address_target(self, guard):
        g = guard(include={"fqdn_suffixes": ["corp.example"]}, exclude={})
        host = _host("web01.corp.example", ["192.0.2.10"], "web01.corp.example")
        assert g.check(host).reasons == ("connect_address_unverifiable:192.0.2.10",)

    def test_suffix_only_scope_admits_hostname_targets_without_dns(self, guard):
        g = guard(include={"fqdn_suffixes": ["corp.example"]}, exclude={})
        assert not g.needs_resolution()
        assert g.check(_host("app", fqdn="app.corp.example", connect_name="app.corp.example")).allowed

    def test_unknown_connect_target_is_refused(self, guard):
        assert guard().check(_host("mystery", fqdn="mystery.corp.example")).reasons == ("connect_target_unknown",)


class TestAddressForms:
    def test_ipv4_mapped_ipv6_cannot_dodge_an_exclusion(self, guard):
        host = _host("db01.corp.example", ["::ffff:192.0.2.200"], "db01.corp.example")
        assert guard().check(host).reasons == ("excluded_cidr:192.0.2.128/25:192.0.2.200",)

    def test_ipv4_mapped_ipv6_counts_as_its_ipv4_address(self, guard):
        assert guard().check(_host("web01.corp.example", ["::ffff:192.0.2.10"], "web01.corp.example")).allowed

    @pytest.mark.parametrize(
        ("address", "why"),
        [("2002:c000:20a::1", "6to4"), ("64:ff9b::c000:20a", "nat64"), ("fe80::1%eth0", "zone_index")],
    )
    def test_ambiguous_forms_are_refused(self, guard, address, why):
        reasons = guard().check(_host("odd.corp.example", [address], "odd.corp.example")).reasons
        assert len(reasons) == 1 and reasons[0].startswith("address_ambiguous:") and reasons[0].endswith(f":{why}")

    def test_ipv6_target_under_ipv4_only_scope_is_outside(self, guard):
        host = _host("v6.corp.example", ["2001:db8::5"], "v6.corp.example")
        assert guard().check(host).reasons == ("address_outside_include_cidrs:2001:db8::5",)


class TestExclusion:
    def test_excluded_cidr_wins_over_include(self, guard):
        host = _host("db01.corp.example", ["192.0.2.200"], "db01.corp.example")
        assert guard().check(host).reasons == ("excluded_cidr:192.0.2.128/25:192.0.2.200",)

    def test_excluded_host_name(self, guard):
        host = _host("legacy01.corp.example", ["192.0.2.40"], "legacy01.corp.example")
        assert guard().check(host).reasons == ("host_excluded:legacy01.corp.example",)

    def test_excluded_hosts_are_canonicalised(self, guard):
        g = guard(exclude={"hosts": ["LEGACY02.Corp.Example.", "::ffff:192.0.2.41"]})
        assert g.check(_host("legacy02.corp.example", ["192.0.2.42"], "legacy02.corp.example")).reasons == (
            "host_excluded:legacy02.corp.example",
        )
        assert g.check(_host("other.corp.example", ["192.0.2.41"], "other.corp.example")).reasons == (
            "host_excluded:192.0.2.41",
        )

    def test_excluded_fqdn_suffix(self, guard):
        g = guard(exclude={"fqdn_suffixes": ["lab.corp.example"]})
        assert g.check(_host("t1", ["192.0.2.50"], "t1.lab.corp.example")).reasons == (
            "excluded_fqdn_suffix:lab.corp.example",
        )

    def test_scope_listed_asset_class_is_excluded(self, guard):
        assert guard().check(_host("fw01", ["192.0.2.60"], asset_class="appliance")).reasons == (
            "asset_class_excluded:appliance",
        )

    def test_ot_ics_is_always_excluded_even_if_scope_omits_it(self, guard):
        g = guard(exclude={})
        assert g.check(_host("plc01", ["192.0.2.20"], asset_class="ot_ics")).reasons == ("asset_class_excluded:ot_ics",)

    def test_under_investigation_needs_ir_acknowledgement(self, guard):
        host = _host("pc7", ["192.0.2.70"], asset_class="under_investigation")
        assert guard().check(host).reasons == ("under_investigation_requires_ir_ack",)


class TestOrganisationalUnits:
    @pytest.fixture
    def ou_guard(self, guard):
        return guard(include={"cidrs": ["192.0.2.0/24"], "fqdn_suffixes": ["corp.example"], "ad_ous": [SERVERS_OU]})

    def test_ou_narrows_the_perimeter(self, ou_guard):
        inside = _host("app01", ["192.0.2.61"], "app01.corp.example", ad_ou=f"CN=app01,{SERVERS_OU}")
        decision = ou_guard.check(inside)
        assert decision.allowed and f"ad_ou:{SERVERS_OU}" in decision.matched
        other = _host("ws9", ["192.0.2.62"], "ws9.corp.example", ad_ou="CN=ws9,OU=Workstations,DC=corp,DC=example")
        assert ou_guard.check(other).reasons == ("outside_include_ous",)
        assert ou_guard.check(_host("x", ["192.0.2.63"], "x.corp.example")).reasons == ("ad_ou_unknown",)

    def test_escaped_comma_is_not_an_rdn_boundary(self, ou_guard):
        sneaky = _host("a", ["192.0.2.64"], "a.corp.example", ad_ou=r"CN=a\,OU=Servers,DC=corp,DC=example")
        assert ou_guard.check(sneaky).reasons == ("outside_include_ous",)

    def test_spaces_inside_values_are_significant_but_not_around_separators(self):
        parent = parse_dn("OU=Domain Controllers,DC=corp,DC=example")
        assert dn_under(parse_dn("CN=dc1, OU=Domain Controllers , DC=corp, DC=example"), parent)
        assert not dn_under(parse_dn("CN=dc1,OU=DomainControllers,DC=corp,DC=example"), parent)

    def test_hex_escapes_and_multivalued_rdns(self):
        assert parse_dn(r"CN=a\2Cb+UID=7,DC=example") == parse_dn(r"UID=7+CN=a\,b,DC=example")


class TestScopeFileValidation:
    @pytest.mark.parametrize(
        "overrides",
        [
            {"valid_from": "2026-01-01T00:00:00"},  # naive datetime
            {"valid_from": "2026-06-10T00:00:00Z", "valid_until": "2026-06-01T00:00:00Z"},
            {"include": {}},
            {"include": {"ad_ous": [SERVERS_OU]}},  # OUs only narrow; they cannot stand alone
            {"include": {"cidrs": ["192.0.2.0/24"], "ad_ous": ["DC=corp,DC=example"]}},  # a whole domain
            {"include": {"cidrs": ["192.0.2.0/24"], "ad_ous": ["OU=x,=bad"]}},
            {"include": {"cidrs": ["192.0.2.0/24"], "cloud": [{"provider": "aws"}]}},  # not enforced yet
            {"include": {"cidrs": ["0.0.0.0/0"]}},
            {"include": {"cidrs": ["0.0.0.0/4"]}},  # broader than any single organisation
            {"include": {"cidrs": ["::/8"]}},
            {"include": {"cidrs": ["192.0.2.10/24"]}},  # host bits set: almost always a typo
            {"include": {"fqdn_suffixes": ["example"]}},
            {"include": {"fqdn_suffixes": ["bad_label.example"]}},
            {"exclude": {"hosts": ["not a host!"]}},
            {"authorised_by": "  "},
            {"surprise": True},
            {"version": 2},
        ],
    )
    def test_invalid_scope_is_rejected(self, make_scope, now, overrides):
        with pytest.raises(ValidationError):
            ScopeFile.model_validate(make_scope(now, **overrides))

    def test_values_are_normalised(self, make_scope, now):
        scope = ScopeFile.model_validate(
            make_scope(now, include={"fqdn_suffixes": [".Corp.Example."]}, exclude={"hosts": ["Web01.Corp.Example."]})
        )
        assert scope.include.fqdn_suffixes == ("corp.example",)
        assert scope.exclude.hosts == ("web01.corp.example",)
