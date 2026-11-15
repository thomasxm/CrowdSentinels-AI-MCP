"""Direct unit tests for posture's small core helpers.

Covers: the ledger actor (actors.py), config parsing (config/loader.py) and model helpers
(config/models.py), the scanner environment (data/vulndb.py), execution-environment helpers (ee.py,
with podman and `which` replaced), BOD due dates (enrich/risk.py), validation messages (errors.py),
run eligibility and --limit safety (executors/), IR holds (holds.py), the posture home (home.py),
locating ansible-inventory and the DNS resolver (inventory/), ledger lookups (ledger.py), address
and name helpers (net.py), setup diff rendering (output.py) and feed freshness (platform_scan.py).

Nothing here touches the network, a container runtime or a real host: DNS, `which`, podman and
the ansible-inventory location are replaced, and all files live under tmp_path.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shlex
import socket
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from src.posture import actors, ee, tooling
from src.posture.config.loader import parse_posture_config, parse_scope
from src.posture.config.models import IncludeRules, IrBridgeConfig, PostureConfig, ServiceAuthConfig
from src.posture.data.vulndb import tool_env
from src.posture.enrich import feeds
from src.posture.enrich.risk import due_within
from src.posture.errors import ConfigError, HoldsError, validation_problems
from src.posture.executors.eligibility import module_available
from src.posture.executors.limits import IMPLICIT_GROUPS, group_names, limit_problem
from src.posture.executors.settings import SYSTEM_KNOWN_HOSTS, ssh_args
from src.posture.holds import decidable, load_ir_holds, needs_addresses
from src.posture.home import PostureHome, resolve_home
from src.posture.inventory import resolve as resolve_module
from src.posture.inventory.ansible_source import find_ansible_inventory
from src.posture.inventory.models import Host
from src.posture.inventory.resolve import dns_resolver
from src.posture.ledger import SCOPE_IMPORTED, append_entry, last_detail, read_entries, recorded_scope_sha
from src.posture.net import ambiguity, canonical_ip, canonical_name, parse_ip
from src.posture.output import setup_diffs
from src.posture.platform_scan import FeedScan, feed_problem
from src.posture.service import ServiceContext
from src.posture.toolstore.lockfile import ExecutionEnvironment
from src.shared.holds_schema import Hold

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def _host(name: str = "web01", *, groups: tuple[str, ...] = ("linux",), **fields: Any) -> Host:
    defaults: dict[str, Any] = {
        "host_id": name,
        "fqdn": None,
        "addresses": (),
        "asset_class": "server_general",
        "connection": "ssh",
    }
    return Host(name=name, groups=groups, **{**defaults, **fields})


def _hold(investigation: str = "INV-1", **host: Any) -> Hold:
    return Hold.model_validate(
        {
            "investigation_id": investigation,
            "host": host,
            "held_by": "analyst@soc",
            "held_at": (NOW - timedelta(hours=1)).isoformat(),
        }
    )


# ── actors.py ─────────────────────────────────────────────────────────────────────────────────
class TestLocalActor:
    @pytest.fixture(autouse=True)
    def _identity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(actors.getpass, "getuser", lambda: "posture")
        monkeypatch.setattr(actors.socket, "gethostname", lambda: "ctl01")

    def test_plain_user_at_host(self, monkeypatch):
        monkeypatch.delenv("SUDO_USER", raising=False)
        assert actors.local_actor() == "posture@ctl01"

    def test_sudo_names_the_operator_acting_as_the_service_user(self, monkeypatch):
        monkeypatch.setenv("SUDO_USER", "alice")
        assert actors.local_actor() == "alice as posture@ctl01"

    @pytest.mark.parametrize("sudo_user", ["", "posture"])
    def test_empty_or_same_sudo_user_is_not_repeated(self, monkeypatch, sudo_user):
        monkeypatch.setenv("SUDO_USER", sudo_user)
        assert actors.local_actor() == "posture@ctl01"


# ── config/loader.py ──────────────────────────────────────────────────────────────────────────
class TestParsePostureConfig:
    ORIGIN = Path("/etc/posture/posture.yaml")

    def test_returns_the_raw_mapping_and_the_validated_model(self):
        document = {"config_version": 1, "tenant": "blue-team", "inventory": {"sources": ["/srv/inv.yml"]}}
        raw, config = parse_posture_config(yaml.safe_dump(document).encode(), self.ORIGIN)
        assert raw == document, "setup edits the raw mapping, so it is returned unchanged"
        assert isinstance(config, PostureConfig)
        assert config.tenant == "blue-team" and config.inventory.sources == ("/srv/inv.yml",)
        assert config.remediation.enabled is False, "unset sections take their defaults"

    @pytest.mark.parametrize(
        ("content", "message"),
        [
            (b"- a\n- list\n", "top level must be a mapping"),
            (b"", "top level must be a mapping"),
            (b"\xff\xfe not utf-8", "not UTF-8 text"),
            (b"config_version: [unclosed\n", "invalid YAML (line 2, column 1)"),
            (b"config_version: 1\nsurprise: true\n", "surprise: Extra inputs are not permitted"),
            (b"config_version: 2\n", "config_version: Input should be 1"),
        ],
    )
    def test_errors_name_the_file_and_the_problem(self, content, message):
        with pytest.raises(ConfigError) as caught:
            parse_posture_config(content, self.ORIGIN)
        assert str(caught.value).startswith(f"{self.ORIGIN}: ")
        assert message in str(caught.value)

    def test_errors_never_echo_the_offending_value(self):
        with pytest.raises(ConfigError, match="tenant") as caught:
            parse_posture_config(b"tenant: Secret Tenant Value\n", self.ORIGIN)
        assert "Secret Tenant Value" not in str(caught.value)


class TestParseScope:
    ORIGIN = Path("incoming/scope.yaml")

    def test_valid_scope_is_normalised(self, make_scope):
        content = make_scope(include={"cidrs": ["192.0.2.0/24"], "fqdn_suffixes": ["Corp.Example."]})
        scope = parse_scope(yaml.safe_dump(content).encode(), self.ORIGIN)
        assert scope.include.cidrs == ("192.0.2.0/24",)
        assert scope.include.fqdn_suffixes == ("corp.example",)
        assert scope.exclude.hosts == ("legacy01.corp.example",)
        assert scope.authorised_by == "Head of Security Operations (test fixture)"

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"valid_until": (NOW - timedelta(days=2)).isoformat()}, "valid_until must be after valid_from"),
            ({"include": {}}, "include must name at least one cidr or fqdn suffix"),
            ({"include": {"cidrs": ["0.0.0.0/0"]}}, "include.cidrs: Value error, CIDR 0.0.0.0/0 is broader than /8"),
            ({"authorised_by": "   "}, "authorised_by: Value error, must name the approving authority"),
            ({"version": 2}, "version: Input should be 1"),
        ],
    )
    def test_incoherent_scope_is_refused(self, make_scope, overrides, message):
        content = yaml.safe_dump(make_scope(NOW, **overrides)).encode()
        with pytest.raises(ConfigError) as caught:
            parse_scope(content, self.ORIGIN)
        assert str(caught.value).startswith(f"{self.ORIGIN}: ") and message in str(caught.value)

    def test_not_a_mapping(self):
        with pytest.raises(ConfigError, match="top level must be a mapping"):
            parse_scope(b"just a string\n", self.ORIGIN)


# ── config/models.py ──────────────────────────────────────────────────────────────────────────
class TestHasPerimeter:
    @pytest.mark.parametrize(
        ("rules", "expected"),
        [
            ({}, False),
            ({"cidrs": ["192.0.2.0/24"]}, True),
            ({"fqdn_suffixes": ["corp.example"]}, True),
            ({"ad_ous": ["OU=Servers,DC=corp,DC=example"]}, False),
            ({"ad_ous": ["OU=Servers,DC=corp,DC=example"], "cidrs": ["198.51.100.0/24"]}, True),
        ],
    )
    def test_only_cidrs_or_suffixes_make_a_perimeter(self, rules, expected):
        assert IncludeRules.model_validate(rules).has_perimeter() is expected


class TestLocalIssuer:
    def test_default_auth_uses_posture_s_own_issuer(self):
        assert ServiceAuthConfig().local_issuer is True

    @pytest.mark.parametrize(
        "source",
        [{"jwks_uri": "https://idp.corp.example/.well-known/jwks.json"}, {"public_key_file": "/etc/posture/idp.pem"}],
    )
    def test_an_external_key_source_is_not_local(self, source):
        assert ServiceAuthConfig.model_validate(source).local_issuer is False


# ── data/vulndb.py ────────────────────────────────────────────────────────────────────────────
class TestToolEnv:
    def test_grype_uses_posture_s_cache_and_never_updates(self, tmp_path):
        env = tool_env(PostureHome(tmp_path), "grype")
        assert env == {
            "GRYPE_DB_CACHE_DIR": str(tmp_path / "cache" / "grype"),
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_VALIDATE_AGE": "false",
        }

    def test_trivy_uses_posture_s_cache(self, tmp_path):
        env = tool_env(PostureHome(tmp_path), "trivy")
        assert env == {"TRIVY_CACHE_DIR": str(tmp_path / "cache" / "trivy"), "TRIVY_NO_PROGRESS": "true"}
        assert not (tmp_path / "cache").exists(), "computing the environment creates nothing"


# ── ee.py ─────────────────────────────────────────────────────────────────────────────────────
class TestContainerfile:
    EE = ExecutionEnvironment(
        base_image="registry.example/library/python", base_tag="3.12-slim", base_digest="sha256:" + "a" * 64,
        python="3.12",
    )  # fmt: skip

    def test_without_collections(self):
        recipe = ee.containerfile(self.EE, [], "d" * 64)
        lines = recipe.splitlines()
        assert lines[0] == f"FROM registry.example/library/python@sha256:{'a' * 64}", "pinned by digest, not tag"
        assert "3.12-slim" not in recipe
        assert "COPY collections/" not in recipe and "ansible-galaxy" not in recipe
        assert "pip install --no-deps --require-hashes -r /tmp/requirements-ee.txt" in recipe
        assert lines[-1] == f'LABEL {ee.LABEL}="{"d" * 64}"' and recipe.endswith("\n")
        assert 'ENTRYPOINT ["/usr/local/bin/posture-ee-entrypoint"]' in lines

    def test_collections_are_installed_offline_in_the_given_order(self):
        recipe = ee.containerfile(self.EE, ["b-1.0.tar.gz", "a-2.0.tar.gz"], "")
        install = next(line for line in recipe.splitlines() if "ansible-galaxy collection install" in line)
        assert "--offline --no-deps" in install
        assert install.endswith(
            f"-p {ee.COLLECTIONS_IN_IMAGE} /tmp/collections/b-1.0.tar.gz /tmp/collections/a-2.0.tar.gz \\"
        )
        assert "COPY collections/ /tmp/collections/" in recipe
        assert f'LABEL {ee.LABEL}=""' in recipe, "the digest's own recipe leaves the label empty"


class TestChooseRuntime:
    @staticmethod
    def _which(*present: str) -> tuple[list[str], Any]:
        asked: list[str] = []

        def which(name: str) -> str | None:
            asked.append(name)
            return f"/usr/bin/{name}" if name in present else None

        return asked, which

    @pytest.mark.parametrize("wanted", ["auto", "podman"])
    def test_podman_unless_docker_is_named(self, wanted):
        asked, which = self._which("podman", "docker")
        assert ee.choose_runtime(wanted, which) == "/usr/bin/podman"
        assert asked == ["podman"], "docker is never looked up unless named"

    def test_auto_never_falls_back_to_docker(self):
        _, which = self._which("docker")
        assert ee.choose_runtime("auto", which) is None

    def test_docker_only_when_named_and_no_fallback_to_podman(self):
        assert ee.choose_runtime("docker", self._which("docker")[1]) == "/usr/bin/docker"
        assert ee.choose_runtime("docker", self._which("podman")[1]) is None


class TestContainersConf:
    def test_lives_beside_ansible_cfg_and_is_not_created(self, tmp_path):
        home = PostureHome(tmp_path)
        path = ee.containers_conf(home)
        assert path == tmp_path / "ansible" / "containers.conf"
        assert path.parent == home.ansible_config.parent
        assert not path.exists()


class TestPodmanVersion:
    @staticmethod
    def _run(returncode: int, stdout: str | None) -> tuple[list[list[str]], Any]:
        calls: list[list[str]] = []

        def run(argv: list[str], **_: Any) -> SimpleNamespace:
            calls.append(argv)
            return SimpleNamespace(returncode=returncode, stdout=stdout)

        return calls, run

    def test_major_and_minor_from_version_output(self):
        calls, run = self._run(0, "podman version 4.9.3\n")
        assert ee.podman_version(run, "/usr/bin/podman") == (4, 9)
        assert calls == [["/usr/bin/podman", "--version"]]

    @pytest.mark.parametrize(
        ("returncode", "stdout"),
        [(1, "podman version 5.0.0\n"), (0, "no version here"), (0, ""), (0, None)],
    )
    def test_unknown_version_is_zero(self, returncode, stdout):
        assert ee.podman_version(self._run(returncode, stdout)[1], "podman") == (0, 0)


class TestMountPath:
    def test_plain_absolute_path_is_returned_as_text(self):
        assert ee.mount_path(Path("/srv/inventory/hosts.yml")) == "/srv/inventory/hosts.yml"

    @pytest.mark.parametrize(
        "path", ["relative/hosts.yml", "/srv/a:b", "/srv/a,b", "/srv/a b", "/srv/a\tb", "/srv/a\nb"]
    )
    def test_relative_or_injectable_paths_are_refused(self, path):
        with pytest.raises(ConfigError, match="cannot be mounted into the execution environment"):
            ee.mount_path(Path(path))


# ── enrich/risk.py ────────────────────────────────────────────────────────────────────────────
class TestDueWithin:
    @staticmethod
    def _risk(due: str | None) -> dict[str, Any]:
        return {"sla": {"due": due}}

    @pytest.mark.parametrize(
        ("due", "days", "expected"),
        [
            ("2026-06-01", 0, True),  # due today
            ("2026-05-01", 0, True),  # overdue
            ("2026-06-08", 7, True),  # boundary: exactly `days` ahead
            ("2026-06-09", 7, False),
            ("2026-06-08T00:00:00+00:00", 7, True),  # a timestamp is read as its date
        ],
    )
    def test_due_date_against_today(self, due, days, expected):
        assert due_within(self._risk(due), NOW, days) is expected

    @pytest.mark.parametrize("risk", [None, {}, {"sla": None}, {"sla": {}}, {"sla": {"due": None}}])
    def test_no_due_date_is_never_due(self, risk):
        assert due_within(risk, NOW, 3650) is False

    def test_unparseable_due_date_is_not_due(self):
        assert due_within(self._risk("next tuesday"), NOW, 3650) is False

    def test_today_is_the_utc_date(self):
        evening_in_chicago = datetime(2026, 6, 1, 23, 30, tzinfo=timezone(timedelta(hours=-5)))  # 2 June UTC
        assert due_within(self._risk("2026-06-02"), evening_in_chicago, 0) is True
        assert due_within(self._risk("2026-06-03"), evening_in_chicago, 0) is False


# ── errors.py ─────────────────────────────────────────────────────────────────────────────────
class _Sample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = 0
    items: list[int] = []
    ok: bool = True

    @model_validator(mode="after")
    def _whole(self) -> _Sample:
        if not self.ok:
            raise ValueError("the whole document is wrong")
        return self


def _validation_error(data: dict[str, Any]) -> ValidationError:
    with pytest.raises(ValidationError) as caught:
        _Sample.model_validate(data)
    return caught.value


class TestValidationProblems:
    def test_names_the_field_path_without_the_value(self):
        text = validation_problems(_validation_error({"port": "hunter2-secret", "items": [1, "x"]}))
        problems = text.split("; ")
        assert any(p.startswith("port: Input should be a valid integer") for p in problems)
        assert any(p.startswith("items.1: Input should be a valid integer") for p in problems), "list index kept"
        assert "hunter2-secret" not in text and "'x'" not in text

    def test_untrusted_keys_are_replaced(self):
        text = validation_problems(_validation_error({"\x1b[31mevil": 1, "k" * 41: 2, "plain_key": 3}))
        assert text.count("<key>: Extra inputs are not permitted") == 2
        assert "plain_key: Extra inputs are not permitted" in text
        assert "\x1b" not in text and "k" * 41 not in text

    def test_document_level_error(self):
        assert validation_problems(_validation_error({"ok": False})) == (
            "(top level): Value error, the whole document is wrong"
        )

    def test_at_most_limit_problems(self):
        exc = _validation_error({"items": ["x"] * 15})
        assert len(validation_problems(exc).split("; ")) == 10
        assert validation_problems(exc, limit=2).split("; ") == [
            "items.0: Input should be a valid integer, unable to parse string as an integer",
            "items.1: Input should be a valid integer, unable to parse string as an integer",
        ]


# ── executors/eligibility.py ──────────────────────────────────────────────────────────────────
class TestModuleAvailable:
    def test_installed_and_missing_modules(self):
        assert module_available("json") is True
        assert module_available("sqlite3") is True
        assert module_available("posture_no_such_module_zz9") is False

    def test_does_not_import_the_module(self):
        name = "this"  # stdlib; importing it prints the Zen of Python
        if name in sys.modules:
            pytest.skip("already imported by something else in this session")
        assert module_available(name) is True
        assert name not in sys.modules, "only looked up, never imported"


# ── executors/limits.py ───────────────────────────────────────────────────────────────────────
class TestGroupNames:
    def test_every_host_group_plus_the_implicit_ones(self):
        hosts = (_host("web01", groups=("linux", "web")), _host("ws01", groups=("windows",)))
        assert group_names(host for host in hosts) == frozenset({"linux", "web", "windows", "all", "ungrouped"})

    def test_no_hosts_still_has_the_implicit_groups(self):
        assert group_names([]) == IMPLICIT_GROUPS == frozenset({"all", "ungrouped"})


class TestLimitProblem:
    GROUPS = frozenset({"linux", "windows", "all", "ungrouped"})

    @pytest.mark.parametrize("name", ["web01", "web01.corp.example", "192.0.2.10", "a_b-c", "w" * 253])
    def test_plain_names_are_addressable(self, name):
        assert limit_problem(_host(name), self.GROUPS) is None

    @pytest.mark.parametrize(
        "name", ["*", "web[01:09]", "web01,db01", "!web01", "web&db", "linux:windows", "-web", ".web", "", "w" * 254]
    )
    def test_patterns_are_not_addressable(self, name):
        assert limit_problem(_host(name), self.GROUPS) == "name_not_addressable"

    @pytest.mark.parametrize("name", ["linux", "all", "ungrouped"])
    def test_a_name_that_is_also_a_group_is_refused(self, name):
        assert limit_problem(_host(name), self.GROUPS) == "name_collides_with_group"


# ── executors/settings.py ─────────────────────────────────────────────────────────────────────
class TestSshArgs:
    def test_enforced_options_and_posture_s_known_hosts(self, tmp_path):
        known = tmp_path / "ssh" / "known_hosts"
        argv = shlex.split(ssh_args(known))
        options = [argv[i + 1] for i, token in enumerate(argv) if token == "-o"]
        assert argv[0] == "-C"
        assert {"StrictHostKeyChecking=yes", "ControlPath=none", "ControlMaster=no", "ForwardAgent=no"} <= set(options)
        assert f"GlobalKnownHostsFile={SYSTEM_KNOWN_HOSTS}" in options
        assert options[-1] == f"UserKnownHostsFile={known}", "posture's known_hosts, never ~/.ssh/known_hosts"

    def test_a_known_hosts_path_with_spaces_stays_one_argument(self):
        argv = shlex.split(ssh_args(Path("/srv/posture home/ssh/known_hosts")))
        assert argv[-2:] == ["-o", "UserKnownHostsFile=/srv/posture home/ssh/known_hosts"]

    def test_a_path_cannot_inject_options(self):
        argv = shlex.split(ssh_args(Path("/x' -o ProxyCommand=evil '")))
        assert "ProxyCommand=evil" not in argv
        assert argv[-1] == "UserKnownHostsFile=/x' -o ProxyCommand=evil '"


# ── holds.py ──────────────────────────────────────────────────────────────────────────────────
def _write_holds(path: Path, holds: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps({"holds_version": 1, "holds": holds}))
    path.chmod(0o600)
    return path


def _hold_entry(**host: Any) -> dict[str, Any]:
    return {"investigation_id": "INV-7", "host": host, "held_by": "analyst@soc", "held_at": NOW.isoformat()}


class TestLoadIrHolds:
    def test_no_holds_file_configured(self):
        loaded = load_ir_holds(PostureConfig())
        assert loaded.path is None and loaded.present is False and loaded.holds == ()

    def test_reads_the_configured_file(self, tmp_path):
        path = _write_holds(tmp_path / "ir" / "holds.json", [_hold_entry(name="web01")])
        loaded = load_ir_holds(PostureConfig(ir_bridge=IrBridgeConfig(holds_file=str(path))))
        assert loaded.path == path and loaded.present is True
        assert [h.investigation_id for h in loaded.active(NOW)] == ["INV-7"]

    def test_tilde_is_the_posture_user_s_home(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        path = _write_holds(tmp_path / "ir" / "holds.json", [_hold_entry(addresses=["192.0.2.30"])])
        loaded = load_ir_holds(PostureConfig(ir_bridge=IrBridgeConfig(holds_file="~/ir/holds.json")))
        assert loaded.path == path and len(loaded.holds) == 1

    def test_missing_file_is_no_holds_unless_required(self, tmp_path):
        missing = str(tmp_path / "ir" / "holds.json")
        loaded = load_ir_holds(PostureConfig(ir_bridge=IrBridgeConfig(holds_file=missing)))
        assert loaded.present is False and loaded.holds == ()
        with pytest.raises(HoldsError, match="ir_bridge.holds_required is set"):
            load_ir_holds(PostureConfig(ir_bridge=IrBridgeConfig(holds_file=missing, holds_required=True)))

    def test_unknown_trusted_owner_stops_selection(self, tmp_path):
        bridge = IrBridgeConfig(holds_file=str(tmp_path / "holds.json"), holds_owners=("posture-no-such-user-zz9",))
        with pytest.raises(HoldsError, match="ir_bridge.holds_owners: no such user 'posture-no-such-user-zz9'"):
            load_ir_holds(PostureConfig(ir_bridge=bridge))


class TestDecidable:
    def test_names_against_a_named_host(self):
        assert decidable(_hold(name="db01"), _host("web01")) is True

    def test_addresses_against_a_host_without_addresses(self):
        assert decidable(_hold(addresses=["192.0.2.30"]), _host("web01")) is False

    @pytest.mark.parametrize("fields", [{"addresses": ("192.0.2.10",)}, {"resolved_addresses": ("192.0.2.10",)}])
    def test_addresses_against_a_host_with_known_or_resolved_addresses(self, fields):
        assert decidable(_hold(addresses=["192.0.2.30"]), _host("web01", **fields)) is True

    def test_names_against_a_host_with_no_usable_name(self):
        host = _host("not a hostname!", addresses=("192.0.2.10",))
        assert decidable(_hold(fqdn="web01.corp.example"), host) is False
        assert decidable(_hold(fqdn="web01.corp.example", addresses=["192.0.2.30"]), host) is True


class TestNeedsAddresses:
    def test_only_holds_naming_addresses_need_resolution(self):
        assert needs_addresses([]) is False
        assert needs_addresses([_hold(name="web01"), _hold(fqdn="db01.corp.example")]) is False
        assert needs_addresses(h for h in [_hold(name="web01"), _hold(addresses=["192.0.2.30"])]) is True


# ── home.py ───────────────────────────────────────────────────────────────────────────────────
class TestLogsDir:
    def test_logs_sit_under_the_posture_home(self, tmp_path):
        home = resolve_home({"CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "h")})
        assert home.logs_dir == tmp_path / "h" / "logs"
        assert home.logs_dir.parent == home.state_dir.parent == home.root
        assert not home.logs_dir.exists(), "the property only names the directory"


# ── inventory/ansible_source.py ───────────────────────────────────────────────────────────────
class TestFindAnsibleInventory:
    @staticmethod
    def _tool(folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        tool = folder / "ansible-inventory"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)
        return tool

    def test_posture_s_own_environment_comes_first(self, tmp_path, monkeypatch):
        beside_python = self._tool(tmp_path / "venv" / "bin")
        on_path = self._tool(tmp_path / "path-bin")
        monkeypatch.setattr(tooling, "bin_dir", lambda: beside_python.parent)
        monkeypatch.setenv("PATH", str(on_path.parent))
        assert find_ansible_inventory() == str(beside_python)

    def test_falls_back_to_path(self, tmp_path, monkeypatch):
        on_path = self._tool(tmp_path / "path-bin")
        monkeypatch.setattr(tooling, "bin_dir", lambda: tmp_path / "empty-venv-bin")
        monkeypatch.setenv("PATH", str(on_path.parent))
        assert find_ansible_inventory() == str(on_path)

    def test_none_when_not_installed(self, tmp_path, monkeypatch):
        (tmp_path / "empty").mkdir()
        monkeypatch.setattr(tooling, "bin_dir", lambda: tmp_path / "empty")
        monkeypatch.setenv("PATH", str(tmp_path / "empty"))
        assert find_ansible_inventory() is None


# ── inventory/resolve.py ──────────────────────────────────────────────────────────────────────
class TestDnsResolver:
    def test_every_answer_canonicalised_and_deduplicated(self, monkeypatch):
        calls: list[tuple[Any, ...]] = []

        def getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
            calls.append((host, port, kwargs))
            tcp = (socket.SOCK_STREAM, socket.IPPROTO_TCP, "")
            return [
                (socket.AF_INET, *tcp, ("192.0.2.10", 0)),
                (socket.AF_INET6, *tcp, ("2001:DB8::10", 0, 0, 0)),
                (socket.AF_INET, *tcp, ("192.0.2.10", 0)),
                (socket.AF_INET6, *tcp, ("::ffff:192.0.2.11", 0, 0, 0)),
                (socket.AF_INET, *tcp, ("garbage", 0)),
            ]

        monkeypatch.setattr(resolve_module.socket, "getaddrinfo", getaddrinfo)
        assert dns_resolver("web01.corp.example") == ("192.0.2.10", "2001:db8::10", "192.0.2.11")
        assert calls == [("web01.corp.example", None, {"proto": socket.IPPROTO_TCP})]

    @pytest.mark.parametrize("error", [socket.gaierror(socket.EAI_NONAME, "unknown"), UnicodeError("label too long")])
    def test_failure_means_no_answers(self, monkeypatch, error):
        def getaddrinfo(*_: Any, **__: Any) -> list[Any]:
            raise error

        monkeypatch.setattr(resolve_module.socket, "getaddrinfo", getaddrinfo)
        assert dns_resolver("nowhere.corp.example") == ()


# ── ledger.py ─────────────────────────────────────────────────────────────────────────────────
class TestLastDetail:
    RECORDS = (
        {"action": "run_finished", "detail": {"run": 1}},
        {"action": SCOPE_IMPORTED, "detail": {"sha256": "a" * 64}},
        {"action": "run_finished", "detail": {"run": 2}},
        {"action": "note"},
    )

    def test_most_recent_entry_with_the_action(self):
        assert last_detail(self.RECORDS, "run_finished") == {"run": 2}
        assert last_detail(self.RECORDS, SCOPE_IMPORTED) == {"sha256": "a" * 64}

    def test_missing_detail_is_empty_and_missing_action_is_none(self):
        assert last_detail(self.RECORDS, "note") == {}
        assert last_detail(self.RECORDS, "never_recorded") is None
        assert last_detail((), "run_finished") is None


class TestRecordedScopeSha:
    def test_latest_import_from_a_real_ledger(self, tmp_path):
        ledger = tmp_path / "state" / "ledger.jsonl"
        assert recorded_scope_sha(read_entries(ledger)) is None, "an absent ledger has no scope"
        append_entry(ledger, actor="t", action=SCOPE_IMPORTED, subject="scope.yaml", detail={"sha256": "1" * 64})
        append_entry(ledger, actor="t", action="run_finished", subject="run-1", detail={"sha256": "f" * 64})
        append_entry(ledger, actor="t", action=SCOPE_IMPORTED, subject="scope.yaml", detail={"sha256": "2" * 64})
        append_entry(ledger, actor="t", action="run_finished", subject="run-2", detail={})
        assert recorded_scope_sha(read_entries(ledger)) == "2" * 64

    def test_no_import_or_import_without_a_digest(self):
        assert recorded_scope_sha(({"action": "run_finished", "detail": {"sha256": "f" * 64}},)) is None
        assert recorded_scope_sha(({"action": SCOPE_IMPORTED, "detail": {}},)) is None


# ── net.py ────────────────────────────────────────────────────────────────────────────────────
class TestParseIp:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("192.0.2.1", ipaddress.IPv4Address("192.0.2.1")),
            ("  192.0.2.1 \n", ipaddress.IPv4Address("192.0.2.1")),
            ("2001:db8::1", ipaddress.IPv6Address("2001:db8::1")),
            ("::ffff:192.0.2.1", ipaddress.IPv4Address("192.0.2.1")),  # mapped: judged as IPv4
        ],
    )
    def test_addresses(self, text, expected):
        assert parse_ip(text) == expected

    def test_a_mapped_address_with_a_zone_stays_ipv6(self):
        address = parse_ip("::ffff:192.0.2.1%eth0")
        assert isinstance(address, ipaddress.IPv6Address) and address.scope_id == "eth0"

    @pytest.mark.parametrize("text", ["", "web01", "192.0.2.0/24", "192.0.2.256", "3221225985", None])
    def test_non_addresses(self, text):
        assert parse_ip(text) is None


class TestCanonicalIp:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("2001:DB8:0:0::1", "2001:db8::1"),
            ("::ffff:198.51.100.7", "198.51.100.7"),
            (" 192.0.2.10", "192.0.2.10"),
            ("web01.corp.example", None),
        ],
    )
    def test_canonical_text(self, text, expected):
        assert canonical_ip(text) == expected


class TestCanonicalName:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("Web01.Corp.Example.", "web01.corp.example"),
            ("  db01 ", "db01"),
            ("under_score.example", "under_score.example"),
            ("a" * 63 + ".example", "a" * 63 + ".example"),
        ],
    )
    def test_valid_names_are_lowered_and_stripped(self, text, expected):
        assert canonical_name(text) == expected

    @pytest.mark.parametrize(
        "text",
        ["", "-web.example", "web-.example", "a" * 64 + ".example", ".".join(["a" * 50] * 5) + ".abc",
         "has space.example", "*.example", "web01..example", "wéb.example"],
    )  # fmt: skip
    def test_invalid_names(self, text):
        assert canonical_name(text) is None


class TestAmbiguity:
    @pytest.mark.parametrize(
        ("address", "reason"),
        [
            ("192.0.2.1", None),
            ("2001:db8::1", None),
            ("fe80::1%eth0", "zone_index"),
            ("2002:c000:201::1", "6to4"),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "teredo"),
            ("64:ff9b::c000:201", "nat64"),
            ("64:ff9b:1::1", "nat64"),
        ],
    )
    def test_forms_the_guard_cannot_judge(self, address, reason):
        assert ambiguity(ipaddress.ip_address(address)) == reason


# ── output.py ─────────────────────────────────────────────────────────────────────────────────
class TestSetupDiffs:
    def test_every_file_diff_in_step_order(self):
        data = {
            "steps": [
                {"id": "dirs", "changes": [{"what": "mkdir"}, {"what": "cfg", "diff": "--- a\n+++ b\n+x"}]},
                {"id": "empty", "changes": []},
                {"id": "units", "changes": [{"what": "unit", "diff": ""}, {"what": "unit2", "diff": "+y"}]},
            ]
        }
        assert setup_diffs(data) == "--- a\n+++ b\n+x\n+y"

    @pytest.mark.parametrize(
        "steps", [[], [{"id": "dirs", "changes": []}], [{"id": "dirs", "changes": [{"what": "x", "diff": None}]}]]
    )
    def test_no_diffs(self, steps):
        assert setup_diffs({"steps": steps}) == "(no file diffs)"


# ── platform_scan.py ──────────────────────────────────────────────────────────────────────────
class TestFeedProblem:
    SPEC = FeedScan("freebsd_inventory.yml", "vuxml", "FreeBSD VuXML data", sqlite3.connect, lambda *_: ({}, [], None))
    HINT = "`crowdsentinel posture data refresh --feed vuxml`"

    @staticmethod
    def _ctx(root: Path) -> ServiceContext:
        return ServiceContext(home=PostureHome(root), now=lambda: NOW)

    @staticmethod
    def _install(root: Path, built: datetime) -> None:
        path = feeds.db_path(PostureHome(root), "vuxml")
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            db.executemany("INSERT INTO meta VALUES (?, ?)", [("built", built.isoformat()), ("records", "3")])
            db.commit()

    def test_no_data(self, posture_home):
        assert feed_problem(self._ctx(posture_home), self.SPEC) == (f"no FreeBSD VuXML data: {self.HINT}", "unknown")

    def test_fresh_data_reports_its_date_as_the_version(self, posture_home):
        self._install(posture_home, NOW - timedelta(days=2))
        assert feed_problem(self._ctx(posture_home), self.SPEC) == (None, "2026-05-30")

    def test_exactly_max_age_is_still_fresh(self, posture_home):
        self._install(posture_home, NOW - timedelta(days=7))
        assert feed_problem(self._ctx(posture_home), self.SPEC) == (None, "2026-05-25")

    def test_stale_data_is_refused(self, posture_home):
        self._install(posture_home, NOW - timedelta(days=7, seconds=1))
        problem, version = feed_problem(self._ctx(posture_home), self.SPEC)
        assert (problem, version) == (f"FreeBSD VuXML data older than 7 days, 0:00:00: {self.HINT}", "unknown")

    def test_future_dated_data_is_refused(self, posture_home):
        self._install(posture_home, NOW + timedelta(days=1))
        problem, version = feed_problem(self._ctx(posture_home), self.SPEC)
        assert problem is not None and "dated in the future" in problem and "check the controller clock" in problem
        assert version == "unknown"

    def test_max_age_comes_from_posture_yaml(self, posture_home, write_yaml):
        vuxml = {"url": "https://vuxml.freebsd.org/freebsd/vuln.xml.xz", "max_age_hours": 24}
        write_yaml(posture_home / "config" / "posture.yaml", {"data_sources": {"feeds": {"vuxml": vuxml}}})
        self._install(posture_home, NOW - timedelta(days=2))
        problem, _ = feed_problem(self._ctx(posture_home), self.SPEC)
        assert problem == f"FreeBSD VuXML data older than 1 day, 0:00:00: {self.HINT}"

    def test_unreadable_data_counts_as_none(self, posture_home):
        path = feeds.db_path(PostureHome(posture_home), "vuxml")
        path.parent.mkdir(parents=True)
        path.write_bytes(b"not a database" * 100)
        assert feed_problem(self._ctx(posture_home), self.SPEC)[0] == f"no FreeBSD VuXML data: {self.HINT}"
        assert os.listdir(path.parent) == ["vuxml.db"], "checking the feed writes nothing beside it"


def test_a_dotted_module_whose_parent_is_missing_is_simply_unavailable():
    from src.posture.executors.eligibility import module_available

    assert module_available("nopkg_zz9.sub") is False
    assert module_available("json.decoder") is True
