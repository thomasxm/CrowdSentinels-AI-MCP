"""Several teams on one controller: each in its own home, <home>/tenants/<name>."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from tests.posture.test_findings import SSH_CVE, XZ_CVE, _write_batch, batch, vuln

from src.posture.config.loader import load_posture_config
from src.posture.errors import ConfigError
from src.posture.home import ENV_HOME, ENV_TENANT, PostureHome, resolve_home

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")


class TestHomes:
    def test_a_tenant_has_its_own_home_and_names(self, tmp_path):
        home = resolve_home({ENV_HOME: str(tmp_path), ENV_TENANT: "blue1"})
        assert home.root == tmp_path / "tenants" / "blue1" and home.tenant == "blue1"
        assert home.named("crowdsentinel-posture") == "crowdsentinel-posture-blue1"
        base = resolve_home({ENV_HOME: str(tmp_path), ENV_TENANT: "default"})
        assert base.root == tmp_path and base.tenant is None and base.named("x") == "x"

    @pytest.mark.parametrize("bad", ["Blue", "../x", "a b", "-x", "x" * 64])
    def test_a_tenant_name_is_a_plain_name(self, tmp_path, bad):
        with pytest.raises(ConfigError, match="lowercase letters"):
            resolve_home({ENV_HOME: str(tmp_path), ENV_TENANT: bad})

    def test_a_tenant_home_given_directly_must_be_that_tenant(self, tmp_path):
        team = tmp_path / "tenants" / "blue1"
        assert resolve_home({ENV_HOME: str(team), ENV_TENANT: "blue1"}).root == team  # units and MCP entries
        with pytest.raises(ConfigError, match="tenant blue1's home, not red2's"):
            resolve_home({ENV_HOME: str(team), ENV_TENANT: "red2"})

    def test_a_tenant_home_refuses_another_tenant_s_posture_yaml(self, tmp_path, write_yaml):
        home = PostureHome(tmp_path / "tenants" / "blue1")
        assert load_posture_config(home).config.tenant == "blue1"  # no file: the defaults name the team
        write_yaml(home.posture_file, {"config_version": 1, "tenant": "red2"})
        with pytest.raises(ConfigError, match="this is tenant 'blue1'"):
            load_posture_config(home)


class TestNames:
    def test_units_and_mcp_entries_carry_the_tenant(self, tmp_path):
        from src.posture.setup.steps.clients import server_name
        from src.posture.setup.steps.service import unit_name
        from src.posture.setup.steps.timers import named_jobs, path_unit

        team, base = PostureHome(tmp_path / "tenants" / "blue1"), PostureHome(tmp_path)
        jobs, worker = named_jobs(team)
        assert {j.name for j in jobs} == {"crowdsentinel-posture-feeds-blue1", "crowdsentinel-posture-rematch-blue1"}
        assert worker.name == "crowdsentinel-posture-worker-blue1"
        assert "Unit=crowdsentinel-posture-worker-blue1.service" in path_unit(tmp_path, worker=worker.name)
        assert (
            unit_name(team) == "crowdsentinel-posture-blue1.service"
            and unit_name(base) == "crowdsentinel-posture.service"
        )
        assert server_name(team) == "crowdsentinel-posture-blue1" and server_name(base) == "crowdsentinel-posture"


def _team(base: Path, name: str, write_yaml, make_scope, inventory_file):
    """A team's home set up the way an operator would: posture.yaml, scope import, findings."""
    import os

    from src.posture.service import ServiceContext, scope_import

    os.environ[ENV_TENANT] = name
    home = resolve_home()
    write_yaml(
        home.posture_file, {"config_version": 1, "tenant": name, "inventory": {"sources": [str(inventory_file)]}}
    )
    ctx = ServiceContext.from_env()
    scope = write_yaml(base / f"scope-{name}.yaml", make_scope(datetime.now(timezone.utc)))
    scope_import(ctx, scope, actor=f"{name}@test")
    return ctx


def test_two_teams_never_see_each_other(posture_home, tmp_path, write_yaml, make_scope, inventory_file, monkeypatch):
    from src.posture.ledger import read_entries
    from src.posture.service import findings_import, findings_query, make_filters

    monkeypatch.setenv(ENV_TENANT, "blue1")
    blue = _team(tmp_path, "blue1", write_yaml, make_scope, inventory_file)
    findings_import(blue, _write_batch(tmp_path, batch("r1", [vuln(SSH_CVE)]), "blue.json"), "blue@test")
    red = _team(tmp_path, "red2", write_yaml, make_scope, inventory_file)
    findings_import(red, _write_batch(tmp_path, batch("r1", [vuln(XZ_CVE, package="xz")]), "red.json"), "red@test")
    issues = lambda ctx: [f["vulnerability"]["id"] for f in findings_query(ctx, make_filters())["findings"]]  # noqa: E731
    assert issues(blue) == ["CVE-2024-6387"] and issues(red) == ["CVE-2024-3094"]
    assert blue.home.findings_db != red.home.findings_db and blue.home.ledger_file != red.home.ledger_file
    assert {e["actor"] for e in read_entries(blue.home.ledger_file)} == {"blue1@test", "blue@test"}


def test_cli_tenant_flag_and_tenants_list(posture_home, tmp_path, write_yaml, make_scope, inventory_file):
    from tests.posture.test_cli import run_cli

    batch_file = _write_batch(tmp_path, batch("r1", [vuln(SSH_CVE)]))
    write_yaml(posture_home / "tenants" / "blue1" / "config" / "posture.yaml",
               {"config_version": 1, "tenant": "blue1", "inventory": {"sources": [str(inventory_file)]}})  # fmt: skip
    imported = run_cli(posture_home, "posture", "--tenant", "blue1", "findings", "import", str(batch_file))
    assert imported.returncode == 0, imported.stderr
    mine = json.loads(run_cli(posture_home, "posture", "--tenant", "blue1", "findings", "list").stdout)
    base = json.loads(run_cli(posture_home, "posture", "findings", "list").stdout)
    assert (mine["tenant"], mine["total"], base["tenant"], base["total"]) == ("blue1", 1, "default", 0)
    write_yaml(posture_home / "tenants" / "red2" / "config" / "posture.yaml", {"config_version": 1, "tenant": "blue1"})
    listed = run_cli(posture_home, "posture", "--tenant", "blue1", "tenants", "list", "-o", "summary")
    assert listed.returncode == 1 and "blue1" in listed.stdout and "red2" in listed.stdout
    assert "this is tenant 'red2'" in listed.stdout  # a home whose posture.yaml names another team
    bad = run_cli(posture_home, "posture", "--tenant", "../x", "findings", "list")
    assert bad.returncode == 2 and "lowercase letters" in bad.stderr


class TestReviewOfD04e250:
    def test_setup_works_on_the_team_s_home_never_the_controller_s(self, tmp_path):
        from src.posture.setup.answers import resolve_settings

        settings = resolve_settings(
            None, env={"HOME": str(tmp_path), ENV_HOME: str(tmp_path / "ph"), ENV_TENANT: "blue1"}
        )
        assert settings.home.root == tmp_path / "ph" / "tenants" / "blue1"
        plain = resolve_settings(None, env={"HOME": str(tmp_path), ENV_TENANT: "blue1"})
        assert plain.home.root == tmp_path / ".crowdsentinel" / "posture" / "tenants" / "blue1"

    def test_system_mode_refuses_a_team(self, tmp_path):
        from src.posture.setup.answers import resolve_settings

        with pytest.raises(ConfigError, match="system mode serves one home"):
            resolve_settings(None, mode_flag="system", env={"HOME": str(tmp_path), ENV_TENANT: "blue1"})

    def test_a_team_s_queue_is_kicked_by_its_own_worker_unit(self, tmp_path, monkeypatch, write_yaml):
        from src.posture import jobs
        from src.posture.service import ServiceContext

        home = PostureHome(tmp_path / "tenants" / "blue1")
        write_yaml(home.posture_file, {"config_version": 1, "tenant": "blue1",
                                       "service": {"transport": "streamable-http"}})  # fmt: skip
        asked = []
        monkeypatch.setattr(jobs, "_worker_active", lambda unit: asked.append(unit) or True)
        assert jobs.kick(ServiceContext(home=home)) == "worker unit (crowdsentinel-posture-worker-blue1.path)"
        assert asked == ["crowdsentinel-posture-worker-blue1.path"]


# ── direct tests (CI policy: every public function named by a test) ──


def test_list_tenants_reads_the_base_home_and_each_team_folder_only(tmp_path, write_yaml):
    from src.posture.tenants import list_tenants

    base = PostureHome(tmp_path / "base")
    write_yaml(base.root / "tenants" / "blue1" / "config" / "posture.yaml", {"config_version": 1, "tenant": "blue1"})
    (base.root / "tenants" / "Not_A_Team").mkdir()  # not a tenant name
    (base.root / "tenants" / "loose-file").write_text("x")
    (base.root / "tenants" / "linked").symlink_to(base.root / "tenants" / "blue1")
    listed = list_tenants(base)
    assert listed["base"] == str(base.root) and listed["ok"] is True
    assert [(r["tenant"], r["home"], r["configured_tenant"]) for r in listed["tenants"]] == [
        ("default", str(base.root), "default"), ("blue1", str(base.root / "tenants" / "blue1"), "blue1")]  # fmt: skip
    assert all(r["problems"] == [] and r["scope"] is False and r["findings_store"] is False for r in listed["tenants"])


def test_list_tenants_names_a_home_that_claims_another_team_and_two_homes_claiming_one(tmp_path, write_yaml):
    from src.posture.tenants import list_tenants

    base = PostureHome(tmp_path / "base")
    write_yaml(base.posture_file, {"config_version": 1, "tenant": "blue1"})  # the base home says blue1 too
    write_yaml(base.root / "tenants" / "blue1" / "config" / "posture.yaml", {"config_version": 1, "tenant": "blue1"})
    write_yaml(base.root / "tenants" / "red2" / "config" / "posture.yaml", {"config_version": 1, "tenant": "blue1"})
    listed = list_tenants(base)
    rows = {r["tenant"]: r for r in listed["tenants"]}
    assert listed["ok"] is False and set(rows) == {"default", "blue1", "red2"}
    assert "this is tenant 'red2'" in rows["red2"]["problems"][0] and "configured_tenant" not in rows["red2"]
    for name in ("default", "blue1"):
        assert rows[name]["problems"] == ["another home also says tenant 'blue1': their findings and Elasticsearch "
                                          "stream would mix"]  # fmt: skip
