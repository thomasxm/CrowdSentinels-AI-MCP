"""IR host holds: schema, safe reading, matching, and enforcement in host selection."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture.errors import HoldsError
from src.posture.holds import applies_to, load_holds, parse_holds
from src.posture.inventory.models import Host
from src.posture.inventory.resolve import parse_selector, resolve
from src.posture.ledger import read_entries
from src.posture.scope import ScopeGuard

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)

NOW = datetime.now(timezone.utc)


def hold(investigation: str = "INV-1", **host) -> dict:
    return {
        "investigation_id": investigation,
        "host": host or {"name": "web01"},
        "reason": "suspected credential theft",
        "held_by": "analyst@soc",
        "held_at": (NOW - timedelta(hours=2)).isoformat(),
    }


def released(entry: dict, at: datetime) -> dict:
    return {**entry, "released_at": at.isoformat(), "released_by": "lead@soc", "evidence_collected": True}


def write_holds(path: Path, holds: list[dict], mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps({"holds_version": 1, "holds": holds}))
    path.chmod(mode)
    return path


def _host(name: str, addresses=(), fqdn=None, host_id=None, connect_name=None, resolved=()) -> Host:
    return Host(
        name=name,
        host_id=host_id or name,
        fqdn=fqdn,
        addresses=tuple(addresses),
        groups=("linux",),
        asset_class="server_general",
        connection="ssh",
        connect_name=connect_name,
        resolved_addresses=tuple(resolved),
    )


class TestSchema:
    def _parse(self, holds):
        return parse_holds(json.dumps({"holds_version": 1, "holds": holds}).encode(), Path("holds.json"))

    def test_valid_file(self):
        (parsed,) = self._parse([hold(id="4c4c4544-0042", fqdn="web01.corp.example", addresses=["192.0.2.10"])])
        assert parsed.investigation_id == "INV-1" and parsed.active(NOW)

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"host": {}}, "needs a name, fqdn or address"),
            ({"host": {"id": "4c4c4544-0042"}}, "id alone cannot be matched"),
            ({"host": {"addresses": ["not-an-ip"]}}, "invalid address"),
            ({"host": {"name": "bad name;rm"}}, "must be a hostname"),
            ({"investigation_id": "INV 1"}, "plain identifier"),
            ({"released_at": NOW.isoformat()}, "released_by and record evidence_collected"),
            ({"released_by": "lead@soc"}, "belong to a release"),
            ({"held_at": "2026-11-13T10:00:00"}, "timezone"),
            ({"unexpected": 1}, "Extra inputs"),
        ],
    )
    def test_invalid_holds_are_errors(self, change, message):
        with pytest.raises(HoldsError, match=message):
            self._parse([{**hold(), **change}])

    def test_release_before_hold_is_invalid(self):
        with pytest.raises(HoldsError, match="before held_at"):
            self._parse([released(hold(), NOW - timedelta(days=3))])

    def test_not_json_and_wrong_version(self):
        with pytest.raises(HoldsError, match="not valid JSON"):
            parse_holds(b"{nope", Path("h.json"))
        with pytest.raises(HoldsError, match="holds_version"):
            parse_holds(json.dumps({"holds_version": 2, "holds": []}).encode(), Path("h.json"))

    def test_release_ends_a_hold_only_once_it_is_reached(self):
        past, future = self._parse(
            [released(hold("INV-1"), NOW - timedelta(minutes=1)), released(hold("INV-2"), NOW + timedelta(hours=1))]
        )
        assert not past.active(NOW) and future.active(NOW)


class TestReading:
    def test_missing_file_means_no_holds_unless_required(self, tmp_path):
        loaded = load_holds(tmp_path / "ir" / "holds.json")
        assert loaded.present is False and loaded.holds == ()
        with pytest.raises(HoldsError, match="holds_required"):
            load_holds(tmp_path / "ir" / "holds.json", required=True)

    def test_not_configured(self):
        assert load_holds(None).path is None

    def test_symlink_is_refused(self, tmp_path):
        real = write_holds(tmp_path / "ir" / "real.json", [hold()])
        link = tmp_path / "ir" / "holds.json"
        link.symlink_to(real)
        with pytest.raises(HoldsError, match="symlink"):
            load_holds(link)

    def test_dangling_symlink_is_refused_not_treated_as_missing(self, tmp_path):
        link = tmp_path / "ir" / "holds.json"
        link.parent.mkdir(mode=0o700)
        link.symlink_to(tmp_path / "nowhere.json")
        with pytest.raises(HoldsError, match="symlink"):
            load_holds(link)

    @pytest.mark.parametrize("mode", [0o602, 0o666])
    def test_file_writable_by_others_is_refused(self, tmp_path, mode):
        path = write_holds(tmp_path / "ir" / "holds.json", [hold()], mode=mode)
        with pytest.raises(HoldsError, match="writable by others"):
            load_holds(path)

    def test_group_writable_file_depends_on_who_is_in_the_group(self, tmp_path, monkeypatch):
        from src.posture import holds as holds_module

        path = write_holds(tmp_path / "ir" / "holds.json", [hold()], mode=0o620)
        monkeypatch.setattr(holds_module, "_group_is_private", lambda gid, owners: True)
        assert len(load_holds(path).holds) == 1  # user-private group: only trusted users
        monkeypatch.setattr(holds_module, "_group_is_private", lambda gid, owners: False)
        with pytest.raises(HoldsError, match="writable by"):
            load_holds(path)

    def test_private_group_detection(self):
        import grp as grp_module
        import pwd as pwd_module

        from src.posture.holds import _group_is_private, trusted_owners

        me = pwd_module.getpwuid(os.geteuid())
        group = grp_module.getgrgid(me.pw_gid)
        others = [p.pw_uid for p in pwd_module.getpwall() if p.pw_gid == me.pw_gid and p.pw_uid != me.pw_uid]
        expected = not others and set(group.gr_mem) <= {me.pw_name}
        assert _group_is_private(me.pw_gid, trusted_owners()) is expected
        assert _group_is_private(me.pw_gid, frozenset({0})) is False  # the posture user itself untrusted

    def test_directory_writable_by_others_is_refused(self, tmp_path):
        path = write_holds(tmp_path / "ir" / "holds.json", [hold()], mode=0o644)
        path.parent.chmod(0o777)
        with pytest.raises(HoldsError, match="world-writable"):
            load_holds(path)

    def test_readable_by_others_is_fine(self, tmp_path):
        path = write_holds(tmp_path / "ir" / "holds.json", [hold()], mode=0o644)
        assert len(load_holds(path).holds) == 1

    def test_not_a_regular_file(self, tmp_path):
        path = tmp_path / "ir" / "holds.json"
        path.mkdir(parents=True, mode=0o700)
        with pytest.raises(HoldsError):
            load_holds(path)

    def test_unreadable_file(self, tmp_path):
        if os.geteuid() == 0:
            pytest.skip("root reads anything")
        path = write_holds(tmp_path / "ir" / "holds.json", [hold()], mode=0o000)
        with pytest.raises(HoldsError, match="cannot read"):
            load_holds(path)


class TestMatching:
    def _hold(self, **host):
        (parsed,) = parse_holds(json.dumps({"holds_version": 1, "holds": [hold(**host)]}).encode(), Path("h"))
        return parsed

    def test_host_id_case_insensitive(self):
        assert applies_to(self._hold(id="ABC-123", name="other"), _host("x", host_id="abc-123"))

    def test_any_address_including_dns_answers(self):
        h = self._hold(addresses=["192.0.2.55"])
        assert applies_to(h, _host("x", addresses=["192.0.2.55"]))
        assert applies_to(h, _host("x", connect_name="x.corp.example", resolved=["192.0.2.55"]))
        assert not applies_to(h, _host("x", addresses=["192.0.2.56"]))

    def test_ipv4_mapped_address_matches(self):
        assert applies_to(self._hold(addresses=["::ffff:192.0.2.55"]), _host("x", addresses=["192.0.2.55"]))

    def test_short_name_matches_fqdn_first_label(self):
        assert applies_to(self._hold(name="WS-042"), _host("ws-042.corp.example", fqdn="ws-042.corp.example"))
        assert applies_to(self._hold(fqdn="ws-042.corp.example"), _host("ws-042"))

    def test_different_fqdns_do_not_match(self):
        assert not applies_to(
            self._hold(fqdn="ws-042.corp.example"), _host("ws-042.lab.example", fqdn="ws-042.lab.example")
        )

    def test_address_named_host_is_not_matched_by_label(self):
        assert not applies_to(self._hold(name="192"), _host("192.0.2.10", addresses=["192.0.2.10"]))


class TestSelection:
    SCOPE = {
        "version": 1,
        "authorised_by": "test",
        "valid_from": (NOW - timedelta(days=1)).isoformat(),
        "valid_until": (NOW + timedelta(days=1)).isoformat(),
        "include": {"cidrs": ["192.0.2.0/24"]},
        "exclude": {"cidrs": ["192.0.2.128/25"]},
    }

    def _resolve(self, holds, acknowledged=frozenset(), hosts=None):
        from src.posture.config.models import ScopeFile

        parsed = parse_holds(json.dumps({"holds_version": 1, "holds": holds}).encode(), Path("h"))
        hosts = hosts or [_host("web01", ["192.0.2.10"]), _host("db01", ["192.0.2.20"]), _host("dmz", ["192.0.2.200"])]
        guard = ScopeGuard(ScopeFile.model_validate(self.SCOPE))
        active = tuple(h for h in parsed if h.active(NOW))
        return resolve(parse_selector("all"), hosts, guard, resolver=None, holds=active, acknowledged=acknowledged)

    def test_held_host_is_refused_with_the_investigation(self):
        result = self._resolve([hold("INV-7", name="web01")])
        assert [a.host.name for a in result.admitted] == ["db01"]
        refused = {r.host.name: r.reasons for r in result.refused}
        assert refused["web01"] == ("ir_hold:INV-7",)
        assert result.held_investigations == {"INV-7"}

    def test_acknowledged_hold_admits_and_is_reported(self):
        result = self._resolve([hold("INV-7", name="web01")], acknowledged=frozenset({"INV-7"}))
        admitted = {a.host.name: a.acknowledged_holds for a in result.admitted}
        assert admitted == {"web01": ("INV-7",), "db01": ()}

    def test_every_investigation_must_be_acknowledged(self):
        holds = [hold("INV-7", name="web01"), hold("INV-8", addresses=["192.0.2.10"])]
        result = self._resolve(holds, acknowledged=frozenset({"INV-7"}))
        assert {r.host.name: r.reasons for r in result.refused}["web01"] == ("ir_hold:INV-8",)

    def test_released_hold_no_longer_applies(self):
        result = self._resolve([released(hold("INV-7", name="web01"), NOW - timedelta(minutes=5))])
        assert {a.host.name for a in result.admitted} == {"web01", "db01"}

    def test_scope_refusal_comes_first(self):
        result = self._resolve([hold("INV-9", name="dmz")])
        assert {r.host.name: r.reasons for r in result.refused}["dmz"][0].startswith("excluded_cidr")
        assert result.held_investigations == frozenset()


@pytest.fixture
def held_home(configured_home, tmp_path, write_yaml, inventory_file):
    """configured_home plus an IR holds file holding web01."""
    holds = write_holds(tmp_path / "ir" / "holds.json", [hold("INV-2026-0042", fqdn="web01.corp.example")])
    write_yaml(
        configured_home / "config" / "posture.yaml",
        {"config_version": 1, "inventory": {"sources": [str(inventory_file)]}, "ir_bridge": {"holds_file": str(holds)}},
    )
    return configured_home, holds


class TestService:
    def test_resolve_reports_holds(self, held_home):
        from src.posture.service import ServiceContext, inventory_resolve

        result = inventory_resolve(ServiceContext.from_env(resolver=None), "all")
        refused = {r["name"]: r["reasons"] for r in result["refused"]}
        assert refused["web01.corp.example"] == ["ir_hold:INV-2026-0042"]
        assert result["ir_holds"]["active"] == 1

    def test_unknown_acknowledgement_is_an_error(self, held_home):
        from src.posture.service import ServiceContext, check_access

        with pytest.raises(HoldsError, match="INV-TYPO"):
            check_access(ServiceContext.from_env(resolver=None), "all", "t@t", frozenset({"INV-TYPO"}))

    def test_damaged_holds_file_stops_selection(self, held_home):
        from src.posture.service import ServiceContext, inventory_resolve

        _, holds = held_home
        holds.write_text("{broken")
        with pytest.raises(HoldsError, match="not valid JSON"):
            inventory_resolve(ServiceContext.from_env(resolver=None), "all")

    def test_doctor_reports_hold_states(self, held_home, write_yaml, inventory_file):
        from src.posture.service import ServiceContext, doctor

        home, holds = held_home

        def check():
            return {c["name"]: c for c in doctor(ServiceContext.from_env())["checks"]}["ir_holds"]

        assert check()["status"] == "ok" and "1 active hold(s)" in check()["detail"]
        holds.chmod(0o666)
        assert check()["status"] == "fail" and "writable by others" in check()["detail"]
        write_yaml(
            home / "config" / "posture.yaml", {"config_version": 1, "inventory": {"sources": [str(inventory_file)]}}
        )
        assert check()["status"] == "warn"

    def test_acknowledged_run_is_recorded(self, posture_home, tmp_path, write_yaml, make_scope):
        from src.posture.service import ServiceContext, check_access, scope_import

        holds = write_holds(tmp_path / "ir" / "holds.json", [hold("INV-5", addresses=["127.0.0.1"])])
        local = {
            "ansible_connection": "local",
            "ansible_host": "127.0.0.1",
            "ansible_python_interpreter": sys.executable,
        }
        inventory = write_yaml(tmp_path / "inv" / "hosts.yml", {"all": {"hosts": {"controller": local}}})
        write_yaml(
            posture_home / "config" / "posture.yaml",
            {"config_version": 1, "inventory": {"sources": [str(inventory)]}, "ir_bridge": {"holds_file": str(holds)}},
        )
        scope = write_yaml(
            tmp_path / "scope.yaml",
            make_scope(datetime.now(timezone.utc), include={"cidrs": ["127.0.0.0/8"]}, exclude={}),
        )
        ctx = ServiceContext.from_env()
        scope_import(ctx, scope, actor="t@t")
        refused = check_access(ctx, "all", "t@t")
        assert refused["runs"] == [] and refused["refused"][0]["reasons"] == ["ir_hold:INV-5"]
        result = check_access(ctx, "all", "t@t", frozenset({"INV-5"}))
        assert result["results"][0]["status"] == "ok"
        assert result["acknowledged_holds"] == {"controller": ["INV-5"]}
        started = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "run_started"]
        assert started[-1]["detail"]["acknowledged_holds"] == {"controller": ["INV-5"]}


class TestConfig:
    def test_holds_file_must_be_absolute_and_required_needs_a_file(self):
        from pydantic import ValidationError

        from src.posture.config.models import IrBridgeConfig

        with pytest.raises(ValidationError, match="absolute"):
            IrBridgeConfig(holds_file="relative/holds.json")
        with pytest.raises(ValidationError, match="needs holds_file"):
            IrBridgeConfig(holds_required=True)
        assert IrBridgeConfig(holds_file="~/ir/holds.json").holds_file == "~/ir/holds.json"


class TestReviewFixes:
    def _resolve(self, holds, hosts, resolver=None, acknowledged=frozenset()):
        from src.posture.config.models import ScopeFile

        scope = {**TestSelection.SCOPE, "include": {"fqdn_suffixes": ["corp.example"]}, "exclude": {}}
        parsed = parse_holds(json.dumps({"holds_version": 1, "holds": holds}).encode(), Path("h"))
        guard = ScopeGuard(ScopeFile.model_validate(scope))
        return resolve(parse_selector("all"), hosts, guard, resolver=resolver, holds=parsed, acknowledged=acknowledged)

    def test_address_holds_trigger_dns_even_without_cidr_rules(self):
        host = _host("web1", connect_name="web1.corp.example", fqdn="web1.corp.example")
        result = self._resolve([hold("INV-3", addresses=["192.0.2.30"])], [host], resolver=lambda _n: ("192.0.2.30",))
        assert result.refused[0].reasons == ("ir_hold:INV-3",)

    def test_hold_that_cannot_be_ruled_out_holds_the_host(self):
        host = _host("web1", connect_name="web1.corp.example", fqdn="web1.corp.example")
        result = self._resolve([hold("INV-3", addresses=["192.0.2.30"])], [host], resolver=lambda _n: ())
        assert result.refused[0].reasons == ("ir_hold_unverifiable:INV-3",)
        acked = self._resolve([hold("INV-3", addresses=["192.0.2.30"])], [host], acknowledged=frozenset({"INV-3"}))
        assert acked.admitted[0].acknowledged_holds == ("INV-3",)

    def test_name_hold_against_an_address_only_host_is_unverifiable(self):
        from src.posture.holds import holds_on

        (parsed,) = parse_holds(
            json.dumps({"holds_version": 1, "holds": [hold("INV-4", name="ws-9")]}).encode(), Path("h")
        )
        found = holds_on(_host("192.0.2.40", addresses=["192.0.2.40"]), [parsed])
        assert found.unverifiable == ("INV-4",) and found.held == ()

    def test_unrelated_hold_with_comparable_identifiers_does_not_hold(self):
        from src.posture.holds import holds_on

        (parsed,) = parse_holds(
            json.dumps({"holds_version": 1, "holds": [hold("INV-4", name="ws-9")]}).encode(), Path("h")
        )
        assert holds_on(_host("web01", addresses=["192.0.2.10"]), [parsed]).investigations == ()

    def test_any_writable_ancestor_is_refused_unless_sticky(self, tmp_path):
        path = write_holds(tmp_path / "shared" / "ir" / "holds.json", [hold()], mode=0o644)
        (tmp_path / "shared").chmod(0o777)
        with pytest.raises(HoldsError, match="world-writable"):
            load_holds(path)
        (tmp_path / "shared").chmod(0o1777)  # sticky, like /tmp: others cannot replace our directory
        assert len(load_holds(path).holds) == 1

    def test_untrusted_owner_is_refused(self, tmp_path):
        from src.posture.holds import _read

        path = write_holds(tmp_path / "ir" / "holds.json", [hold()], mode=0o644)
        with pytest.raises(HoldsError, match="owned by uid"):
            _read(path, frozenset({0}))  # as if the file belonged to someone else
        with pytest.raises(HoldsError, match="no such user"):
            load_holds(path, owners=("no-such-user-xyz",))

    def test_control_characters_in_free_text_are_removed(self):
        entry = {**hold(), "reason": "evil\x1b[2J\u2028text", "held_by": "a\x07b"}
        (parsed,) = parse_holds(json.dumps({"holds_version": 1, "holds": [entry]}).encode(), Path("h"))
        assert parsed.reason == "evil[2Jtext" and parsed.held_by == "ab"

    def test_errors_do_not_echo_injected_keys(self):
        entry = {**hold(), "\x1b]0;pwned\x07": 1}
        with pytest.raises(HoldsError) as caught:
            parse_holds(json.dumps({"holds_version": 1, "holds": [entry]}).encode(), Path("h"))
        assert "\x1b" not in str(caught.value) and "pwned" not in str(caught.value)

    def test_hold_recorded_after_selection_stops_the_run(self, held_home, tmp_path):
        from src.posture import service

        _, holds_path = held_home
        ctx = service.ServiceContext.from_env(resolver=None)
        selection = service._select(ctx, "all")
        ws01 = next(h for h in selection.result.in_scope if h.name == "ws01.corp.example")
        write_holds(
            holds_path, [hold("INV-2026-0042", fqdn="web01.corp.example"), hold("INV-LATE", fqdn="ws01.corp.example")]
        )
        keep, stopped = service._still_releasable(ctx, selection, (ws01,), frozenset())
        assert keep == () and stopped[0].detail == "ir_hold_appeared:INV-LATE"

    def test_doctor_warns_when_the_configured_file_is_missing(self, held_home):
        from src.posture.service import ServiceContext, doctor

        _, holds_path = held_home
        holds_path.unlink()
        check = {c["name"]: c for c in doctor(ServiceContext.from_env())["checks"]}["ir_holds"]
        assert check["status"] == "warn" and "does not exist" in check["detail"]


# ── direct tests (CI policy: every public function named by a test) ──


@pytest.mark.parametrize("named, host, expected", [
    ({"id": "ABC-123", "name": "other"}, _host("x", host_id="abc-123"), True),  # the inventory id, any case
    ({"name": "WS-042"}, _host("ws-042.corp.example", fqdn="ws-042.corp.example"), True),  # short name, FQDN's label
    ({"fqdn": "ws-042.corp.example"}, _host("ws-042.lab.example", fqdn="ws-042.lab.example"), False),
    ({"addresses": ["192.0.2.55"]}, _host("x", connect_name="x.corp.example", resolved=["192.0.2.55"]), True),
    ({"addresses": ["192.0.2.55"]}, _host("x", addresses=["192.0.2.56"]), False),
    ({"id": "other", "name": "web01"}, _host("web01"), True),  # an id that differs still leaves the name
])  # fmt: skip
def test_identifies_matches_a_hold_s_host_by_id_name_fqdn_or_address(named, host, expected):
    from src.posture.holds import identifies
    from src.shared.holds_schema import HeldHost

    assert identifies(HeldHost(**named), host) is expected


def test_identifies_reads_a_handoff_s_host_the_same_way():
    from src.posture.holds import identifies
    from src.shared.handoff_schema import HandoffHost

    named = HandoffHost(name="web01", reason="beaconing")
    assert identifies(named, _host("web01.corp.example", fqdn="web01.corp.example"))
    assert not identifies(named, _host("web02", addresses=["192.0.2.10"]))
