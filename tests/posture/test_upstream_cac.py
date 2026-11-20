"""The `cac` upstream (ComplianceAsCode content-mcp in its own Python environment): argument policy,
the environment's manifest check, install swapped in whole, launch only when the environment is
as built, and only the read-only lookups registered. The live run is in the commit message."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from src.posture import upstream_runtime, upstreams

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")
LOOKUPS = list(upstreams.CAC_TOOLS)


@pytest.fixture
def ctx(configured_home):
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _configure(ctx, allow: list[str]) -> None:
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["upstreams"] = [{"name": "cac", "preset": "cac", "allow": allow}]
    config_file.write_text(yaml.safe_dump(document))


class FakeStore:
    """The content store's interface: packs by digest; materialize writes a small tree."""

    def __init__(self, tmp: Path):
        self.lock = SimpleNamespace(content={"content-mcp": SimpleNamespace(sha256="a" * 64),
                                             "ssg-source": SimpleNamespace(sha256="b" * 64)})  # fmt: skip
        self.installed: list[str] = []

    def install(self, pack):
        self.installed.append(pack)
        return "already installed", {}

    def materialize(self, pack, destination):
        tree = destination / pack
        (tree / "ssg").mkdir(parents=True)
        (tree / "ssg" / "constants.py").write_text("X = 1\n")
        return tree


class TestPolicy:
    def test_identifiers_text_and_numbers_are_checked(self):
        assert upstreams.check_cac("get_rule_details", {"rule_id": "sshd_set_idle_timeout"}) == {
            "rule_id": "sshd_set_idle_timeout", "include_rendered": False, "rendered_detail": "metadata"}  # fmt: skip
        assert upstreams.check_cac("search_rules", {"query": " ClientAlive ", "severity": "HIGH", "limit": 5}) == {
            "query": "ClientAlive", "severity": "high", "limit": 5}  # fmt: skip
        assert upstreams.check_cac("list_products", {}) == {}
        for tool, bad in (("get_rule_details", {"rule_id": "../x"}), ("get_rule_details", {}),
                          ("get_rule_details", {"rule_id": "Bad-Id"}), ("search_rules", {"query": "x" * 201}),
                          ("search_rules", {"query": "a\x1bb"}), ("search_rules", {"limit": 0}), ("search_rules", {"limit": True}),
                          ("search_rules", {"severity": "critical"}), ("list_products", {"product": "rhel9"}),
                          ("get_profile_details", {"profile_id": "cis"}), ("parse_policy_document", {"source": "/etc/shadow"}),
                          ("update_requirement_rules", {})):  # fmt: skip
            with pytest.raises(upstreams.UpstreamError):
                upstreams.check_cac(tool, bad)

    def test_only_lookups_are_in_the_preset(self):
        offered = set(upstreams.PRESETS["cac"].tools)
        for never in ("generate_rule_boilerplate", "generate_control_files", "update_requirement_rules",
                      "parse_policy_document", "validate_rule_yaml", "get_requirement_file_path", "get_rendered_rule"):  # fmt: skip
            assert never not in offered
        env = dict(upstreams.PRESETS["cac"].env)
        assert env["CONTENT_AGENT_AI__ENABLED"] == "false" and env["CONTENT_AGENT_CONTENT__AUTO_UPDATE"] == "false"
        assert env["PATH"] == "{scratch}/no-programs" and env["HTTPS_PROXY"] == "http://127.0.0.1:9"


class TestEnvironment:
    def _built(self, tmp_path, monkeypatch):
        runs = []

        def run(argv, what):
            runs.append(what)
            if what == "creating the environment":
                python = Path(argv[-1]) / "bin" / "python"
                python.parent.mkdir(parents=True)
                python.write_text("#!/bin/sh\n")
                (python.parent / "python3").symlink_to("python")

        monkeypatch.setattr(upstream_runtime, "_run", run)
        store = FakeStore(tmp_path)
        root = tmp_path / "upstreams" / "cac" / "runtime"
        root.parent.mkdir(parents=True)
        runtime = upstream_runtime.RUNTIMES["content-mcp"]
        return root, runtime, store, runs

    def test_install_builds_aside_records_every_file_and_swaps_in(self, tmp_path, monkeypatch):
        root, runtime, store, runs = self._built(tmp_path, monkeypatch)
        assert "not installed" in upstream_runtime.problem(root, runtime, store)
        built = upstream_runtime.install(root, runtime, store)
        assert runs == ["creating the environment", "installing the packages", "installing the server"]
        assert store.installed == ["content-mcp", "ssg-source"] and not (root.parent / "runtime.new").exists()
        assert upstream_runtime.problem(root, runtime, store) is None and built["files"] >= 3
        manifest = json.loads((root / "MANIFEST.json").read_text())
        assert manifest["files"]["venv/bin/python3"] == "-> python" and "src" not in str(manifest["files"])
        assert manifest["files"]["data"].startswith("d ") and manifest["wanted"]["python"] == sys.version.split()[0]
        assert upstream_runtime.digest_file(root).read_text().strip() == built["manifest_sha256"]
        assert (root / "data" / "ssg-source" / "ssg" / "constants.py").is_file()

    @pytest.mark.parametrize(
        "change", ["edit", "extra", "link", "new_link", "lock", "manifest", "empty_dir", "mode", "root_link"]
    )
    def test_any_change_is_refused(self, tmp_path, monkeypatch, change):
        root, runtime, store, _runs = self._built(tmp_path, monkeypatch)
        upstream_runtime.install(root, runtime, store)
        constants = root / "data" / "ssg-source" / "ssg" / "constants.py"
        if change == "edit":
            constants.write_text("import os\n")
        elif change == "extra":
            (constants.parent / "sitecustomize.py").write_text("x = 1\n")
        elif change == "link":
            constants.unlink()
            constants.symlink_to("/etc/passwd")
        elif change == "new_link":  # a link that was not there (a module loaded from outside the tree)
            (constants.parent / "sitecustomize.py").symlink_to("/etc/passwd")
        elif change == "manifest":  # a file changed and the manifest rewritten to match: its digest is outside
            constants.write_text("import os\n")
            manifest = json.loads((root / "MANIFEST.json").read_text())
            manifest["files"] = upstream_runtime.files(root)
            (root / "MANIFEST.json").write_text(json.dumps(manifest, sort_keys=True))
        elif change == "empty_dir":  # a namespace package that was not there
            (root / "data" / "ssg-source" / "planted").mkdir()
        elif change == "mode":
            constants.chmod(0o666)
        elif change == "root_link":  # the tree swapped for a link to a prepared copy
            copy = root.with_name("copy")
            root.rename(copy)
            root.symlink_to(copy)
        else:
            store.lock.content["ssg-source"].sha256 = "c" * 64
        found = upstream_runtime.problem(root, runtime, store)
        assert found and ("manifest" in found or "another lock" in found or "not installed" in found), found

    def test_a_reinstall_replaces_the_old_tree_whole(self, tmp_path, monkeypatch):
        root, runtime, store, _runs = self._built(tmp_path, monkeypatch)
        upstream_runtime.install(root, runtime, store)
        (root / "data" / "ssg-source" / "planted.py").write_text("x\n")
        upstream_runtime.install(root, runtime, store)
        assert not (root / "data" / "ssg-source" / "planted.py").exists()
        assert upstream_runtime.problem(root, runtime, store) is None


class TestLaunch:
    def test_the_environment_is_checked_before_every_start(self, ctx, monkeypatch, tmp_path):
        _configure(ctx, ["list_products"])
        problems = iter(["does not match its manifest (x)", None])
        monkeypatch.setattr(upstream_runtime, "problem", lambda root, runtime, store: next(problems))
        workdir = upstreams.upstream_dir(ctx, "cac")
        with pytest.raises(upstreams.UpstreamError, match="environment: does not match"):
            upstreams._launch(ctx, upstreams.PRESETS["cac"], workdir, tmp_path)
        command, args, env = upstreams._launch(ctx, upstreams.PRESETS["cac"], workdir, tmp_path)
        assert command == str(workdir / "runtime" / "venv" / "bin" / "python")
        assert args[:4] == ("-I", "-B", "-m", "content_agent")
        assert env["CONTENT_AGENT_CONTENT__REPOSITORY"] == str(workdir / "runtime" / "data" / "ssg-source")
        assert (
            env["CONTENT_AGENT_JOBS__DATABASE"].startswith(str(tmp_path)) and env["PATH"] == f"{tmp_path}/no-programs"
        )


@pytest.mark.asyncio
async def test_only_the_allowed_lookups_are_registered_and_checked_before_the_upstream(ctx, monkeypatch):
    from src.posture.server import build_server

    _configure(ctx, ["get_rule_details", "search_rules"])
    seen = []

    async def fake(c, name, tool, arguments, actor):
        seen.append((tool, arguments))
        return {"upstream": name, "tool": tool, "untrusted": "ok", "truncated": False}

    monkeypatch.setattr(upstreams, "acall", fake)
    async with Client(build_server()) as client:
        tools = {t.name: t for t in await client.list_tools() if t.name.startswith("cac_")}
        assert sorted(tools) == ["cac_get_rule_details", "cac_search_rules"]
        assert tools["cac_get_rule_details"].annotations.openWorldHint is False
        await client.call_tool("cac_get_rule_details", {"rule_id": "sshd_set_idle_timeout"})
        with pytest.raises(ToolError, match="content identifier"):
            await client.call_tool("cac_get_rule_details", {"rule_id": "../../etc"})
    assert seen == [("get_rule_details", {"rule_id": "sshd_set_idle_timeout", "include_rendered": False,
                                          "rendered_detail": "metadata"})], "a refusal never reaches the upstream"  # fmt: skip


def test_the_setup_step_plans_an_install_when_the_environment_is_not_as_built(ctx, monkeypatch):
    from src.posture.setup.steps.upstreams import UpstreamsStep

    _configure(ctx, ["list_products"])
    monkeypatch.setattr(
        upstream_runtime, "problem", lambda root, runtime, store: "not installed (`posture setup` installs it)"
    )
    changes = UpstreamsStep()._runtimes(SimpleNamespace(home=ctx.home, check=False))
    assert [c.action for c in changes] == ["install_runtime"] and changes[0].target.endswith("/upstreams/cac/runtime")
    monkeypatch.setattr(upstream_runtime, "problem", lambda root, runtime, store: None)
    assert UpstreamsStep()._runtimes(SimpleNamespace(home=ctx.home, check=False)) == ()


def test_the_requirements_lock_pins_every_package_by_hash():
    text = upstream_runtime.RUNTIMES["content-mcp"].requirements.read_text()
    pins = [line for line in text.splitlines() if "==" in line and not line.startswith("#")]
    assert pins and all(line.rstrip().endswith("\\") for line in pins), "every pin is followed by its hashes"
    assert "mcp==1.26.0" in text, "mcp 2.x breaks the server (it was written for 1.x)"


def test_a_long_running_server_rehashes_only_after_a_change(tmp_path, monkeypatch):
    built = TestEnvironment()._built(tmp_path, monkeypatch)
    root, runtime, store, _runs = built
    upstream_runtime.install(root, runtime, store)
    upstream_runtime._VERIFIED.clear()
    assert upstream_runtime.problem(root, runtime, store) is None  # the full check
    hashed = []
    real = upstream_runtime._sha256
    monkeypatch.setattr(upstream_runtime, "_sha256", lambda path: hashed.append(path) or real(path))
    assert upstream_runtime.problem(root, runtime, store) is None
    assert all("data" not in str(p) for p in hashed), "nothing changed: a stat pass, no file hashed"
    constants = root / "data" / "ssg-source" / "ssg" / "constants.py"
    constants.write_text("X = 2\n")
    assert "manifest" in upstream_runtime.problem(root, runtime, store), "a change is hashed and refused"


# ── direct tests (CI policy: every public function named by a test) ──


@pytest.mark.asyncio
async def test_register_cac_adds_only_allowed_lookups_named_after_the_upstream(ctx, monkeypatch):
    from fastmcp import FastMCP

    from src.posture.tools.upstreams_cac import register_cac

    seen = []

    async def fake(c, name, tool, arguments, actor):
        seen.append((name, tool, arguments))
        return {"upstream": name, "tool": tool, "untrusted": "ok", "truncated": False}

    monkeypatch.setattr(upstreams, "acall", fake)
    mcp = FastMCP("direct")
    register_cac(mcp, ctx, "content", ("list_products", "search_rules", "parse_policy_document"))
    async with Client(mcp) as client:
        tools = {t.name: t for t in await client.list_tools()}
        assert sorted(tools) == ["content_list_products", "content_search_rules"], "never a tool the preset lacks"
        assert all(t.annotations.readOnlyHint and t.annotations.openWorldHint is False for t in tools.values())
        await client.call_tool("content_search_rules", {"query": " sshd ", "severity": "HIGH"})
    assert seen == [("content", "search_rules", {"query": "sshd", "severity": "high"})]


@pytest.mark.asyncio
async def test_register_cac_with_nothing_allowed_registers_nothing(ctx):
    from fastmcp import FastMCP

    from src.posture.tools.upstreams_cac import register_cac

    mcp = FastMCP("direct")
    register_cac(mcp, ctx, "cac", ())
    async with Client(mcp) as client:
        assert await client.list_tools() == []
