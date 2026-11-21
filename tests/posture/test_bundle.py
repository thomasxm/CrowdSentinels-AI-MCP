"""Signed offline bundles (src/posture/bundle.py) and installing from one (setup --bundle).
Building fetches from the network, so the artefact fetch and the wheel download are stand-ins
here (a real build and an install with no network are checked by hand); signing, verifying and
the coreutils/OpenSSH bootstrap check run for real."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.posture import bundle
from src.posture.bundle import BundleError

WHEEL = "crowdsentinel_mcp_server-0.6.0-py3-none-any.whl"
HOST_PYTHON = f"{sys.version_info.major}.{sys.version_info.minor}"  # setup --bundle wants the controller's own


def _keypair(folder: Path, name: str) -> Path:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key


def _forge(target: Path, key: Path) -> None:
    """Sign SHA256SUMS as it stands with ssh-keygen directly (bundle.sign refuses a bundle that
    does not match its own list): the organisation's key over a list a forger wrote."""
    done = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", bundle.NAMESPACE],
                          input=(target / bundle.SUMS).read_bytes(), capture_output=True, check=True)  # fmt: skip
    (target / bundle.SIGNATURE).write_bytes(done.stdout)


def _resum(target: Path) -> None:
    """Rewrite SHA256SUMS after a deliberate change (as a forger with the key would)."""
    manifest = json.loads((target / bundle.MANIFEST).read_text())
    (target / bundle.SUMS).write_text(bundle._sums(target, manifest["files"]))


@pytest.fixture
def built(configured_home, tmp_path, monkeypatch):
    """An unsigned bundle built with stand-in artefacts and wheels."""
    from src.posture.service import ServiceContext

    fetched = []

    def fake_fetch(relative, upstream, target, sha256, settings):
        fetched.append(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(f"stand-in for {sha256}".encode())

    def fake_wheels(root, project, requirements, platform, python):
        (root / "wheels").mkdir(exist_ok=True)
        (root / "wheels" / "a-1.0-py3-none-any.whl").write_bytes(b"wheel a")
        (root / "wheels" / WHEEL).write_bytes(b"posture")
        return WHEEL

    monkeypatch.setattr(bundle, "_fetch", fake_fetch)
    monkeypatch.setattr(bundle, "_wheels", fake_wheels)
    ctx = ServiceContext.from_env()
    target = tmp_path / "bundle"
    return bundle.build(ctx, target, "linux-x86_64", HOST_PYTHON, data=False, ee=False), target, fetched, ctx


@pytest.fixture
def signed(built, tmp_path):
    _, target, _, ctx = built
    key = _keypair(tmp_path, "org")
    bundle.sign(target, key)
    return target, key, ctx


class TestBuild:
    def test_the_layout_manifest_and_sums(self, built):
        result, target, _, ctx = built
        from src.posture.service import active_lock

        lock = active_lock(ctx)
        manifest = json.loads((target / bundle.MANIFEST).read_text())
        files = manifest["files"]
        sums = bundle._parse_sums((target / bundle.SUMS).read_bytes())
        assert result["signed"] is False and result["files"] == len(sums) == len(files) + 1
        assert {manifest[k] for k in ("platform", "python", "posture_wheel")} == {"linux-x86_64", HOST_PYTHON, WHEEL}
        trivy = lock.tools["trivy"]
        artefact = trivy.artifacts["linux-x86_64"]
        assert files[f"mirror/trivy/{trivy.version}/{artefact.filename}"]["source"] == artefact.url
        pack = lock.content["sharphound"]
        assert f"mirror/sharphound/{pack.version}/{pack.filename}" in files
        assert any(p.startswith("mirror/collections/") for p in files)
        assert {"wheels/a-1.0-py3-none-any.whl", "requirements-posture.lock.txt", bundle.SETUP} <= set(files)
        for relative, digest in sums.items():
            assert digest == hashlib.sha256((target / relative).read_bytes()).hexdigest()

    def test_setup_sh_installs_this_bundle_s_wheels_by_hash(self, built):
        _, target, _, _ = built
        script = (target / bundle.SETUP).read_text()
        assert f"python{HOST_PYTHON}" in script and f"wheels/{WHEEL}" in script and "--require-hashes" in script
        assert "PIP_NO_INDEX=1" in script and "PIP_CONFIG_FILE=/dev/null" in script and "setup --bundle" in script
        assert script.index("ssh-keygen -Y verify") < script.index("sha256sum --strict") < script.index("-m venv")
        assert script.count("--only-binary=:all:") == 2
        assert subprocess.run(["sh", "-n", str(target / bundle.SETUP)], check=False).returncode == 0
        usage = subprocess.run(["sh", str(target / bundle.SETUP)], capture_output=True, text=True, check=False)
        assert usage.returncode == 2 and "--bundle-pubkey" in usage.stderr

    def test_only_bundled_tools_of_the_platform_are_carried(self, configured_home):
        from src.posture.service import ServiceContext, active_lock

        lock = active_lock(ServiceContext.from_env())
        trivy = lock.tools["trivy"]
        byo = lock.model_copy(
            update={"tools": {**lock.tools, "trivy": trivy.model_copy(update={"distribution": "byo"})}}
        )
        carried = {p for p, _, _ in bundle._artefacts(lock, "linux-x86_64")}
        assert any(p.startswith("mirror/trivy/") for p in carried)
        assert not any(p.startswith("mirror/trivy/") for p, _, _ in bundle._artefacts(byo, "linux-x86_64"))
        only_arm = lock.model_copy(update={"tools": {"trivy": trivy.model_copy(update={"artifacts": {
            k: v for k, v in trivy.artifacts.items() if k != "linux-x86_64"}})}})  # fmt: skip
        assert not any(p.startswith("mirror/trivy/") for p, _, _ in bundle._artefacts(only_arm, "linux-x86_64"))

    @pytest.mark.parametrize(("platform", "python"), [("windows-x86_64", "3.13"), ("linux-x86_64", "2.7")])
    def test_a_platform_or_python_posture_does_not_build_for(self, configured_home, tmp_path, platform, python):
        from src.posture.service import ServiceContext

        with pytest.raises(BundleError, match="platform"):
            bundle.build(ServiceContext.from_env(), tmp_path / "b", platform, python)

    def test_a_directory_that_is_not_empty_is_refused(self, configured_home, tmp_path):
        from src.posture.service import ServiceContext

        (tmp_path / "b").mkdir()
        (tmp_path / "b" / "x").write_text("x")
        with pytest.raises(BundleError, match="empty or new"):
            bundle.build(ServiceContext.from_env(), tmp_path / "b")


def test_a_fetched_artefact_that_is_not_the_lockfile_s_is_refused_and_removed(tmp_path, monkeypatch):
    from src.posture.toolstore import sources

    def fake_download(url, target, **_):
        target.write_bytes(b"not it")
        return type("D", (), {"sha256": "0" * 64})()

    monkeypatch.setattr(sources, "download", fake_download)
    settings = type("S", (), {"max_download_mb": 1, "timeout_seconds": 5, "ca_bundle": None, "mirror": None,
                              "local_mirror": None})()  # fmt: skip
    with pytest.raises(BundleError, match="is not the lockfile's"):
        bundle._fetch("x/1/x.tar.gz", "https://example.invalid/x.tar.gz", tmp_path / "x.tar.gz", "a" * 64, settings)
    assert not (tmp_path / "x.tar.gz").exists()


def test_the_wheel_step_needs_uv(tmp_path, monkeypatch):
    monkeypatch.setattr(bundle.shutil, "which", lambda name: None)
    with pytest.raises(BundleError, match="uv is needed"):
        bundle._wheels(tmp_path, tmp_path, tmp_path / "r.txt", "linux-x86_64", "3.13")


class TestSignAndVerify:
    def test_signed_and_verified_by_the_key_or_the_approver_keys(self, signed):
        target, key, _ = signed
        result = bundle.verify(target, bundle.keys_from(Path(f"{key}.pub"), ()))
        assert result["verified"] is True and result["signed_by"] == "bundle-key"
        approvers = (type("K", (), {"identity": "alice@corp", "key": Path(f"{key}.pub").read_text().strip()})(),)
        assert bundle.verify(target, bundle.keys_from(None, approvers))["signed_by"] == "alice@corp"

    def test_an_offline_host_checks_it_with_openssh_and_coreutils_alone(self, signed, tmp_path):
        """The bootstrap check setup.sh documents, before posture is installed."""
        target, key, _ = signed
        allowed = tmp_path / "allowed_signers"
        allowed.write_text(f'org namespaces="{bundle.NAMESPACE}" {Path(f"{key}.pub").read_text()}')
        argv = ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "org", "-n", bundle.NAMESPACE,
                "-s", str(target / bundle.SIGNATURE)]  # fmt: skip
        with (target / bundle.SUMS).open("rb") as sums:
            assert subprocess.run(argv, stdin=sums, capture_output=True, check=False).returncode == 0
        check = ["sha256sum", "--strict", "--quiet", "-c", bundle.SUMS]
        assert subprocess.run(check, cwd=target, capture_output=True, check=False).returncode == 0
        (target / "wheels" / WHEEL).write_bytes(b"tampered")
        assert subprocess.run(check, cwd=target, capture_output=True, check=False).returncode != 0

    @pytest.mark.parametrize(
        "change",
        ["changed", "extra", "link", "sums", "unsigned", "missing", "dangling", "dirlink", "outside", "twice",
         "malformed", "no-manifest", "manifest-disagrees"],
    )  # fmt: skip
    def test_a_bundle_that_is_not_what_was_signed_is_refused(self, signed, change):
        target, key, _ = signed
        wheel = target / "wheels" / "a-1.0-py3-none-any.whl"
        sums = target / bundle.SUMS
        resign = True
        if change == "changed":
            wheel.write_bytes(b"tampered")
            resign = False
        elif change == "extra":
            (target / "wheels" / "evil.whl").write_bytes(b"x")
            resign = False
        elif change == "link":
            wheel.unlink()
            wheel.symlink_to("/etc/hostname")
            resign = False
        elif change == "sums":  # SHA256SUMS edited after signing
            sums.write_text(sums.read_text().replace("a-1.0", "b-1.0"))
            resign = False
        elif change == "unsigned":
            (target / bundle.SIGNATURE).unlink()
            resign = False
        elif change == "missing":
            wheel.unlink()
            resign = False
        elif change == "dangling":
            (target / "wheels" / "dangling").symlink_to("/nonexistent/x")
            resign = False
        elif change == "dirlink":
            (target / "wheels" / "dirlink").symlink_to("/etc")
            resign = False
        elif change == "outside":  # a signed list naming a real file outside the bundle, its hash right
            (target.parent / "escape").write_bytes(b"outside")
            sums.write_text(sums.read_text() + f"{hashlib.sha256(b'outside').hexdigest()}  ../escape\n")
        elif change == "twice":
            sums.write_text(sums.read_text() + sums.read_text().splitlines(keepends=True)[0])
        elif change == "malformed":
            sums.write_text(sums.read_text().replace("  ", " *", 1))
        elif change == "no-manifest":
            sums.write_text("".join(x for x in sums.read_text().splitlines(keepends=True) if bundle.MANIFEST not in x))
        elif change == "manifest-disagrees":  # SHA256SUMS and manifest.json both signed, listing different files
            manifest = json.loads((target / bundle.MANIFEST).read_text())
            manifest["files"].pop("wheels/a-1.0-py3-none-any.whl")
            (target / bundle.MANIFEST).write_text(json.dumps(manifest))
            listed = bundle._parse_sums(sums.read_bytes())
            listed[bundle.MANIFEST] = hashlib.sha256((target / bundle.MANIFEST).read_bytes()).hexdigest()
            sums.write_text("".join(f"{d}  {p}\n" for p, d in sorted(listed.items())))
        if resign:
            _forge(target, key)
        with pytest.raises(BundleError):
            bundle.verify(target, bundle.keys_from(Path(f"{key}.pub"), ()))

    def test_another_key_s_signature_is_refused(self, signed, tmp_path):
        target, _, _ = signed
        stranger = _keypair(tmp_path, "stranger")
        with pytest.raises(BundleError, match="no trusted key's"):
            bundle.verify(target, bundle.keys_from(Path(f"{stranger}.pub"), ()))

    def test_something_that_is_no_bundle(self, tmp_path):
        (tmp_path / "b").mkdir()
        with pytest.raises(BundleError, match="no readable SHA256SUMS"):
            bundle.verify(tmp_path / "b", [("k", "ssh-ed25519 AAAA")])
        os.symlink(tmp_path / "b", tmp_path / "link")
        with pytest.raises(BundleError, match="not a bundle directory"):
            bundle.verify(tmp_path / "link", [("k", "ssh-ed25519 AAAA")])

    def test_signing_needs_a_built_bundle(self, tmp_path):
        with pytest.raises(BundleError, match="build the bundle first"):
            bundle.sign(tmp_path, tmp_path / "key")

    def test_keys_from_needs_a_key(self, tmp_path):
        with pytest.raises(BundleError, match="give --pubkey"):
            bundle.keys_from(None, ())
        with pytest.raises(BundleError, match="no public key"):
            bundle.keys_from(tmp_path / "absent.pub", ())


@pytest.mark.parametrize("name", ["../x", ".", "a/b", "", "x" * 80])
def test_an_mcp_bundle_name_is_a_name_under_the_home(configured_home, name):
    from src.posture.service import ServiceContext

    with pytest.raises(BundleError, match="name:"):
        bundle.home_bundle(ServiceContext.from_env(), name)


def test_the_build_job_request_is_checked():
    from src.posture.operations import OperationError, validate

    assert validate("bundle_build", {"name": "b1", "platform": "linux-x86_64", "python": "3.12"})["name"] == "b1"
    for bad in ({"name": "../x", "platform": "linux-x86_64", "python": "3.13"},
                {"name": "b", "platform": "darwin", "python": "3.13"}, {"name": "b", "platform": "linux-x86_64", "python": "4"}):  # fmt: skip
        with pytest.raises(OperationError):
            validate("bundle_build", bad)


def test_the_cli_signs_and_verifies_in_every_format(built, tmp_path):
    from tests.posture.test_cli import run_cli

    _, target, _, ctx = built
    key = _keypair(tmp_path, "org")
    assert run_cli(ctx.home.root, "posture", "bundle", "sign", str(target), "--key", str(key)).returncode == 0
    for fmt in ("json", "table", "summary"):
        done = run_cli(ctx.home.root, "posture", "bundle", "verify", str(target), "--pubkey", f"{key}.pub", "-o", fmt)
        assert done.returncode == 0 and "verified" in done.stdout, done.stderr
    (target / "wheels" / "evil.whl").write_bytes(b"x")
    refused = run_cli(ctx.home.root, "posture", "bundle", "verify", str(target), "--pubkey", f"{key}.pub")
    assert refused.returncode != 0 and "not in SHA256SUMS" in refused.stderr


@pytest.mark.asyncio
async def test_an_mcp_client_verifies_with_the_approver_keys_and_queues_builds(approver, built, monkeypatch):
    import shutil

    from fastmcp import Client

    from src.posture import jobs
    from src.posture.server import build_server

    monkeypatch.setattr(jobs, "kick", lambda c: "test")  # no detached runner: the build is only queued
    ctx, alice, _ = approver
    _, target, _, _ = built
    bundle.sign(target, alice)
    shutil.copytree(target, bundle.home_bundle(ctx, "b1"))
    async with Client(build_server()) as client:
        verified = json.loads((await client.call_tool("posture_bundle_verify", {"name": "b1"}))[0].text)
        queued = json.loads((await client.call_tool("posture_bundle_build", {"name": "b2"}))[0].text)
    assert verified["verified"] is True and verified["signed_by"] == "alice@corp"
    assert queued["kind"] == "bundle_build" and queued["status"] == "queued" and queued["runner"] == "test"


class TestSetupFromABundle:
    def _args(self, target, key, **extra):
        return argparse.Namespace(bundle=target, bundle_pubkey=key, uninstall=False, **extra)

    def test_a_verified_bundle_gives_its_wheels_and_its_mirror(self, signed):
        from src.posture.cli import _with_bundle
        from src.posture.setup.answers import resolve_settings

        target, key, _ = signed
        settings = _with_bundle(resolve_settings(None), self._args(target, Path(f"{key}.pub")))
        assert settings.bundle == target.resolve()
        assert (("tool_store", "local_mirror"), str(target.resolve() / "mirror")) in settings.config_overrides

    @pytest.mark.parametrize("problem", ["no-key", "no-bundle", "uninstall", "stranger", "tampered", "version"])
    def test_setup_refuses_before_any_step_runs(self, signed, tmp_path, problem):
        from src.posture.cli import _with_bundle
        from src.posture.setup.answers import resolve_settings

        target, key, _ = signed
        args = self._args(target, Path(f"{key}.pub"))
        if problem == "no-key":
            args.bundle_pubkey = None
        elif problem == "no-bundle":
            args.bundle = None
        elif problem == "uninstall":
            args.uninstall = True
        elif problem == "stranger":
            args.bundle_pubkey = Path(f"{_keypair(tmp_path, 'stranger')}.pub")
        elif problem == "tampered":
            (target / "wheels" / WHEEL).write_bytes(b"one byte changed")
        elif problem == "version":  # signed, intact, but for another posture release
            manifest = json.loads((target / bundle.MANIFEST).read_text())
            (target / bundle.MANIFEST).write_text(json.dumps({**manifest, "posture_version": "0.0.1"}))
            _resum(target)
            bundle.sign(target, key)
        with pytest.raises(BundleError):
            _with_bundle(resolve_settings(None), args)

    def test_the_cli_refuses_an_unverified_bundle(self, signed, tmp_path):
        from tests.posture.test_cli import run_cli

        target, _, ctx = signed
        stranger = _keypair(tmp_path, "stranger")
        done = run_cli(ctx.home.root, "posture", "setup", "--check", "--bundle", str(target),
                       "--bundle-pubkey", f"{stranger}.pub")  # fmt: skip
        assert done.returncode == 2 and "no trusted key's" in done.stderr
        alone = run_cli(ctx.home.root, "posture", "setup", "--check", "--bundle", str(target))
        assert alone.returncode == 2 and "go together" in alone.stderr

    def test_the_python_step_installs_from_the_bundle_s_wheels(self, tmp_path, monkeypatch):
        import sys

        from src.posture.setup.steps import packages

        monkeypatch.setattr(packages, "environment_drift", lambda requirements: ["x missing (want 1)"])
        ctx = type("C", (), {"settings": type("S", (), {"bundle": tmp_path})(), "which": lambda self, n: None})()
        (change,) = packages.PythonEnvStep().plan(ctx)
        assert change.target == str(tmp_path) and "bundle's wheels" in change.detail
        argv = packages.PythonEnvStep()._argv(ctx, change)
        assert argv[:5] == [sys.executable, "-I", "-m", "pip", "install"] and "--no-index" in argv
        assert argv[argv.index("--find-links") + 1] == str(tmp_path / "wheels") and "--require-hashes" in argv
        assert argv[argv.index("-r") + 1] == str(packages.REQUIREMENTS) and "--only-binary=:all:" in argv
        assert argv[1] == "-I" and "--isolated" in argv  # nothing from the current directory or PIP_* variables

    def test_the_data_step_says_what_a_bundle_does_not_carry(self, tmp_path):
        from src.posture.setup.steps.data import DataStep

        ctx = type("C", (), {"settings": type("S", (), {"bundle": tmp_path})()})()
        assert "no vulnerability data" in DataStep().skip_reason(ctx)


class TestReviewOf1149ef3:
    """setup.sh checks before it installs; sign checks what it signs; the target's own wheels."""

    def _run_setup_sh(self, target, pubkey, tmp_path):
        env = {**os.environ, "POSTURE_VENV": str(tmp_path / "venv"), "POSTURE_PYTHON": sys.executable}
        return subprocess.run(["sh", str(target / bundle.SETUP), "--bundle-pubkey", str(pubkey)], env=env,
                              capture_output=True, text=True, timeout=600, check=False)  # fmt: skip

    @pytest.mark.parametrize(
        "change", ["wheel", "unlisted", "link", "fifo", "stranger", "unsigned", "lock", "newline-name", "fifo-sums"]
    )
    def test_setup_sh_refuses_before_installing_anything(self, signed, tmp_path, change):
        target, key, _ = signed
        pubkey = Path(f"{key}.pub")
        if change == "wheel":
            (target / "wheels" / WHEEL).write_bytes(b"attacker code")
        elif change == "unlisted":
            (target / "wheels" / "zz-1.0-py3-none-any.whl").write_bytes(b"x")
        elif change == "link":
            (target / "wheels" / "link.whl").symlink_to(target / "wheels" / WHEEL)
        elif change == "fifo":
            os.mkfifo(target / "wheels" / "pipe")
        elif change == "stranger":
            pubkey = Path(f"{_keypair(tmp_path, 'stranger')}.pub")
        elif change == "unsigned":
            (target / bundle.SIGNATURE).unlink()
        elif change == "newline-name":  # reads as the two names the unlisted check leaves out
            (target / "SHA256SUMS\nSHA256SUMS.sig").write_bytes(b"x")
        elif change == "fifo-sums":  # a FIFO where SHA256SUMS should be: refused, never a hang
            (target / bundle.SIGNATURE).rename(target / "sig.keep")
            os.mkfifo(target / bundle.SIGNATURE)
        elif change == "lock":
            (target / "requirements-posture.lock.txt").write_text("evil==1.0 --hash=sha256:" + "0" * 64 + "\n")
        done = self._run_setup_sh(target, pubkey, tmp_path)
        assert done.returncode == 3 and "nothing installed" in done.stderr, done.stderr
        assert not (tmp_path / "venv").exists()

    def test_setup_sh_refuses_another_python(self, signed, tmp_path):
        target, key, _ = signed
        other = tmp_path / "python-other"
        other.write_text("#!/bin/sh\necho 3.99\n")
        other.chmod(0o755)
        env = {**os.environ, "POSTURE_VENV": str(tmp_path / "venv"), "POSTURE_PYTHON": str(other)}
        done = subprocess.run(["sh", str(target / bundle.SETUP), "--bundle-pubkey", f"{key}.pub"], env=env,
                              capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
        assert done.returncode == 3 and f"for Python {HOST_PYTHON}" in done.stderr and "is 3.99" in done.stderr
        assert not (tmp_path / "venv").exists()

    def test_nothing_in_the_current_directory_or_the_environment_runs(self, signed, tmp_path):
        """A stray venv.py/pip.py where the operator stands, or PYTHONPATH/PIP_* in their shell, never
        reach the Python that setup.sh runs (review of 71a9fae)."""
        target, key, _ = signed
        stray = tmp_path / "downloads"
        stray.mkdir()
        for name in ("venv.py", "pip.py", "ensurepip.py"):
            (stray / name).write_text("open(__file__ + '.ran', 'w').close()\n")
        env = {**os.environ, "POSTURE_VENV": str(tmp_path / "venv"), "POSTURE_PYTHON": sys.executable,
               "PYTHONPATH": str(stray), "PIP_TARGET": str(tmp_path / "elsewhere")}  # fmt: skip
        subprocess.run(["sh", str(target / bundle.SETUP), "--bundle-pubkey", f"{key}.pub"], cwd=stray, env=env,
                       capture_output=True, text=True, timeout=600, check=False)  # fmt: skip
        assert (tmp_path / "venv").is_dir()  # got as far as making the environment
        assert not list(stray.glob("*.ran")) and not (tmp_path / "elsewhere").exists()

    def test_an_existing_environment_is_emptied_and_what_was_planted_never_runs(self, signed, tmp_path):
        """Review of 00dea60: a .pth planted in an existing POSTURE_VENV ran under -I."""
        target, key, _ = signed
        venv = tmp_path / "venv"
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
        venv.chmod(0o755)  # as setup.sh makes it (umask 022): accepted, then emptied
        site = next(venv.glob("lib/python*/site-packages"))
        (site / "evil.pth").write_text(f"import os; open({str(tmp_path / 'PLANTED')!r}, 'w').close()\n")
        self._run_setup_sh(target, Path(f"{key}.pub"), tmp_path)
        assert not (tmp_path / "PLANTED").exists() and not (site / "evil.pth").exists()

    def test_a_re_run_accepts_the_environment_setup_sh_made(self, signed, tmp_path):
        target, key, _ = signed
        first = self._run_setup_sh(target, Path(f"{key}.pub"), tmp_path)
        assert (tmp_path / "venv").stat().st_mode & 0o022 == 0, first.stderr
        again = self._run_setup_sh(target, Path(f"{key}.pub"), tmp_path)
        assert "only you can write to" not in again.stderr and again.returncode != 3

    def _sh(self, target, key, tmp_path, venv, cwd=None, **extra):
        env = {**os.environ, "POSTURE_VENV": venv, "POSTURE_PYTHON": sys.executable, **extra}
        return subprocess.run(["sh", str(target / bundle.SETUP), "--bundle-pubkey", f"{key}.pub"], env=env,
                              cwd=cwd, capture_output=True, text=True, timeout=600, check=False)  # fmt: skip

    def test_a_relative_environment_path_is_where_the_operator_stands(self, signed, tmp_path):
        target, key, _ = signed
        self._sh(target, key, tmp_path, "relvenv", cwd=tmp_path)
        assert (tmp_path / "relvenv" / "pyvenv.cfg").is_file()

    def test_a_link_written_with_a_slash_is_still_a_link(self, signed, tmp_path):
        target, key, _ = signed
        real = tmp_path / "real"
        real.mkdir(mode=0o755)
        (real / "keep").write_text("keep me")
        (tmp_path / "link").symlink_to(real)
        done = self._sh(target, key, tmp_path, f"{tmp_path / 'link'}//")
        assert done.returncode == 3 and (real / "keep").read_text() == "keep me"

    def test_a_parent_anyone_can_write_to_is_refused(self, signed, tmp_path):
        target, key, _ = signed
        (tmp_path / "open").mkdir()
        (tmp_path / "open").chmod(0o777)
        done = self._sh(target, key, tmp_path, str(tmp_path / "open" / "venv"))
        assert done.returncode == 3 and "can be written by anyone" in done.stderr

    def test_a_relative_path_entry_never_runs_a_planted_tool(self, signed, tmp_path):
        target, key, _ = signed
        planted = target / "sha256sum"
        planted.write_text(f"#!/bin/sh\n: > {tmp_path / 'PLANTED'}\nexit 0\n")
        planted.chmod(0o755)
        done = self._sh(target, key, tmp_path, str(tmp_path / "venv"), cwd=target, PATH=f".::{os.environ['PATH']}")
        assert not (tmp_path / "PLANTED").exists() and done.returncode == 3  # and the extra file is refused

    def test_a_path_with_no_absolute_entry_falls_back_to_the_system_s(self, signed, tmp_path):
        """Review of ed98356: PATH=. left an empty PATH, and dash then ran ./dirname from the cwd."""
        target, key, _ = signed
        for tool in ("dirname", "sha256sum", "grep"):
            (tmp_path / tool).write_text(f"#!/bin/sh\n: > {tmp_path / 'PLANTED'}\nexit 0\n")  # no PATH needed
            (tmp_path / tool).chmod(0o755)
        env = {"HOME": str(tmp_path), "PATH": ".", "POSTURE_VENV": str(tmp_path / "venv"),
               "POSTURE_PYTHON": sys.executable}  # fmt: skip
        subprocess.run(["/bin/sh", str(target / bundle.SETUP), "--bundle-pubkey", f"{key}.pub"], env=env,
                       cwd=tmp_path, capture_output=True, text=True, timeout=600, check=False)  # fmt: skip
        assert not (tmp_path / "PLANTED").exists()

    def test_a_path_through_a_link_back_to_the_bundle_s_parent_is_refused(self, signed, tmp_path):
        """Review of eb2503f: compared as text, <linked parent>/<name> passed though it was the bundle's parent."""
        target, key, _ = signed
        (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\n")  # the bundle's parent, dressed as an environment
        tmp_path.chmod(0o755)
        (tmp_path.parent / f"{tmp_path.name}-link").symlink_to(tmp_path.parent)
        venv = tmp_path.parent / f"{tmp_path.name}-link" / tmp_path.name
        done = self._sh(target, key, tmp_path, str(venv))
        assert done.returncode == 3 and "holds the bundle" in done.stderr and (target / bundle.SUMS).is_file()

    def test_slash_is_never_the_environment(self, signed, tmp_path):
        target, key, _ = signed
        done = self._sh(target, key, tmp_path, "//")
        assert done.returncode == 3 and "POSTURE_VENV is /" in done.stderr

    @pytest.mark.parametrize("where", ["home", "holds-bundle", "inside-bundle"])
    def test_a_directory_that_is_not_an_environment_is_never_emptied(self, signed, tmp_path, where):
        target, key, _ = signed
        venv = {"home": tmp_path / "home", "holds-bundle": target.parent, "inside-bundle": target / "venv"}[where]
        venv.mkdir(mode=0o755, exist_ok=True)
        venv.chmod(0o755)
        (venv / "keep").write_text("keep me")
        if where == "holds-bundle":  # looks like an environment: only the holds-the-bundle check refuses it
            (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
        done = self._sh(target, key, tmp_path, str(venv))
        assert done.returncode == 3 and (venv / "keep").read_text() == "keep me", done.stderr
        assert (target / bundle.SUMS).is_file()

    def test_an_environment_others_can_write_to_is_refused(self, signed, tmp_path):
        target, key, _ = signed
        (tmp_path / "venv").mkdir()
        (tmp_path / "venv").chmod(0o777)
        done = self._run_setup_sh(target, Path(f"{key}.pub"), tmp_path)
        assert done.returncode == 3 and "only you can write to" in done.stderr

    def test_setup_sh_installs_only_after_the_checks_pass(self, signed, tmp_path):
        target, key, _ = signed
        done = self._run_setup_sh(target, Path(f"{key}.pub"), tmp_path)
        # the stand-in wheels are not real ones: pip fails, but only after every check passed
        assert done.returncode not in (0, 2, 3) and (tmp_path / "venv").is_dir(), done.stderr

    def test_sign_checks_what_it_signs(self, built, tmp_path):
        _, target, _, _ = built
        key = _keypair(tmp_path, "org")
        (target / "wheels" / WHEEL).write_bytes(b"changed after the build")
        with pytest.raises(BundleError, match="not what SHA256SUMS lists"):
            bundle.sign(target, key)
        assert not (target / bundle.SIGNATURE).exists()

    def test_sign_never_writes_through_a_link(self, built, tmp_path):
        _, target, _, _ = built
        (tmp_path / "elsewhere").write_text("keep me")
        (target / bundle.SIGNATURE).symlink_to(tmp_path / "elsewhere")
        with pytest.raises(BundleError):
            bundle.sign(target, _keypair(tmp_path, "org"))
        assert (tmp_path / "elsewhere").read_text() == "keep me"

    def test_the_target_python_s_requirements_not_the_build_host_s(self):
        text = (
            "a==1 ; python_full_version == '3.12.*' \\\n    --hash=sha256:" + "1" * 64 + "\n"
            "a==2 ; python_full_version >= '3.13' \\\n    --hash=sha256:" + "2" * 64 + "\n"
            "w==1 ; sys_platform == 'win32' \\\n    --hash=sha256:" + "3" * 64 + "\n"
            "b==1 \\\n    --hash=sha256:" + "4" * 64 + "\n"
        )
        for python, kept in (("3.12", ["a==1", "b==1"]), ("3.13", ["a==2", "b==1"])):
            lines = bundle._target_requirements(text, "linux-x86_64", python).splitlines()
            assert [line.split(" ")[0] for line in lines] == kept
            assert all(";" not in line and "--hash=sha256:" in line for line in lines)

    def test_the_packaged_lock_gives_each_python_its_own_ansible_core(self):
        text = (Path(bundle.__file__).parent / "setup" / "requirements-posture.lock.txt").read_text()
        cores = {py: [line.split(" ")[0] for line in bundle._target_requirements(text, "linux-x86_64", py).splitlines()
                      if line.startswith("ansible-core==")] for py in ("3.11", "3.12", "3.13")}  # fmt: skip
        assert all(len(found) == 1 for found in cores.values()) and len({f[0] for f in cores.values()}) == 3

    @pytest.mark.parametrize("field", ["platform", "python"])
    def test_setup_refuses_a_bundle_for_another_controller(self, signed, field):
        from src.posture.cli import _with_bundle
        from src.posture.setup.answers import resolve_settings

        target, key, _ = signed
        manifest = json.loads((target / bundle.MANIFEST).read_text())
        other = {"platform": "linux-aarch64" if manifest["platform"] == "linux-x86_64" else "linux-x86_64",
                 "python": "3.10" if HOST_PYTHON != "3.10" else "3.11"}[field]  # fmt: skip
        (target / bundle.MANIFEST).write_text(json.dumps({**manifest, field: other}))
        _resum(target)
        bundle.sign(target, key)
        args = argparse.Namespace(bundle=target, bundle_pubkey=Path(f"{key}.pub"), uninstall=False)
        with pytest.raises(BundleError, match="this bundle is for"):
            _with_bundle(resolve_settings(None), args)

    def test_a_bundle_name_is_checked_when_the_job_is_queued(self):
        from src.posture.operations import OperationError, validate

        with pytest.raises(OperationError, match="name"):
            validate("bundle_build", {"name": "a@b", "platform": "linux-x86_64", "python": "3.13"})

    def test_a_build_into_a_new_directory_tree(self, configured_home, tmp_path, monkeypatch):
        from src.posture.service import ServiceContext

        monkeypatch.setattr(bundle, "_fetch", lambda relative, upstream, target, sha256, settings: (
            target.parent.mkdir(parents=True, exist_ok=True), target.write_bytes(b"x")))  # fmt: skip
        monkeypatch.setattr(bundle, "_wheels", lambda root, *a: ((root / "wheels").mkdir(), (root / "wheels" / WHEEL)
                            .write_bytes(b"p"), WHEEL)[-1])  # fmt: skip
        result = bundle.build(
            ServiceContext.from_env(),
            tmp_path / "new" / "tree" / "b",
            "linux-x86_64",
            HOST_PYTHON,
            data=False,
            ee=False,
        )
        assert (tmp_path / "new" / "tree" / "b" / bundle.SUMS).is_file() and result["files"] > 3


# ── direct tests (CI policy: every public function named by a test) ──


def test_verify_with_approvers_trusts_the_approver_keys_posture_yaml_names(approver, built):
    ctx, alice, mallory = approver
    _, target, _, _ = built
    bundle.sign(target, alice)
    assert bundle.verify_with_approvers(ctx, target)["signed_by"] == "alice@corp"
    bundle.sign(target, mallory)
    with pytest.raises(BundleError, match="no trusted key's"):
        bundle.verify_with_approvers(ctx, target)


def test_verify_with_approvers_checks_only_against_a_key_it_is_given(approver, built):
    ctx, alice, mallory = approver
    _, target, _, _ = built
    bundle.sign(target, mallory)
    assert bundle.verify_with_approvers(ctx, target, Path(f"{mallory}.pub"))["signed_by"] == "bundle-key"
    bundle.sign(target, alice)
    with pytest.raises(BundleError, match="no trusted key's"):  # the given key replaces the approvers
        bundle.verify_with_approvers(ctx, target, Path(f"{mallory}.pub"))


def test_verify_with_approvers_needs_a_key_when_posture_yaml_names_no_approver(signed):
    target, _, ctx = signed
    with pytest.raises(BundleError, match="give --pubkey"):
        bundle.verify_with_approvers(ctx, target)
