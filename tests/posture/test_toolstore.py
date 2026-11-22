"""Tool store: pinned, hash-verified scanner binaries, installed atomically and checked for tampering.

Artefacts are served by a real local HTTP server acting as an air-gapped mirror, so
downloads, hashing and extraction are exercised for real without depending on the internet.
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import stat
import tarfile
import threading
from pathlib import Path

import pytest

from src.posture.config.models import ToolStoreConfig
from src.posture.errors import ConfigError, ToolStoreError
from src.posture.home import PostureHome
from src.posture.toolstore.lockfile import PLATFORMS, Lockfile, load_lockfile
from src.posture.toolstore.store import ToolStore, controller_platform

PLATFORM = "linux-x86_64"


@pytest.fixture
def mirror(tmp_path):
    """A real HTTP server on loopback; `requests` counts GETs."""
    root = tmp_path / "mirror"
    root.mkdir()
    requests: list[str] = []

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(root), **kwargs)

        def do_GET(self):  # noqa: N802 - http.server API
            requests.append(self.path)
            super().do_GET()

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield type("Mirror", (), {"root": root, "url": f"http://127.0.0.1:{server.server_port}", "requests": requests})
    server.shutdown()


def _tarball(members: dict[str, bytes], symlinks: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), 0o755
            tar.addfile(info, io.BytesIO(content))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return buffer.getvalue()


def _publish(mirror, tool: str, version: str, filename: str, payload: bytes) -> str:
    """Put an artefact where the mirror layout expects it: <mirror>/<tool>/<version>/<filename>."""
    path = mirror.root / tool / version / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def _lock(tool: str, filename: str, sha256: str, fmt: str = "tar.gz", member: str | None = "scanner") -> Lockfile:
    artifact = {"url": f"https://downloads.example/{tool}/{filename}", "sha256": sha256, "format": fmt}
    if member:
        artifact["member"] = member
    return Lockfile.model_validate(
        {
            "lock_version": 1,
            "tools": {
                tool: {
                    "version": "1.2.3",
                    "license": "Apache-2.0",
                    "distribution": "bundled",
                    "binary": "scanner",
                    "provenance": {"checksums_url": f"https://downloads.example/{tool}/checksums.txt"},
                    "artifacts": {PLATFORM: artifact},
                }
            },
        }
    )


def _store(tmp_path, lock: Lockfile, mirror, **settings) -> ToolStore:
    config = ToolStoreConfig(mirror=mirror.url, **settings)
    return ToolStore(PostureHome(tmp_path / "home"), lock, config)


BINARY = b"#!/bin/sh\necho scanner 1.2.3\n"


class TestPackagedLockfile:
    def test_pins_real_upstream_artefacts_for_every_platform(self):
        lock = load_lockfile()
        assert {"trivy", "grype", "osv-scanner"} <= set(lock.tools)
        for tool in lock.tools.values():
            assert set(tool.artifacts) == set(PLATFORMS)
            assert tool.distribution == "bundled"
            # a checksums file on the release, or (trivy-mcp, none published) the release's GitHub record
            assert tool.provenance.checksums_url.startswith(("https://github.com/", "https://api.github.com/repos/"))
            for artifact in tool.artifacts.values():
                assert artifact.url.startswith("https://github.com/") and len(artifact.sha256) == 64

    @pytest.mark.parametrize(
        "artifact",
        [
            {"url": "http://downloads.example/a.tar.gz", "sha256": "a" * 64, "format": "tar.gz", "member": "x"},
            {"url": "file:///etc/passwd", "sha256": "a" * 64, "format": "binary"},
            {"url": "https://downloads.example/a", "sha256": "not-a-digest", "format": "binary"},
            {"url": "https://downloads.example/a.tar.gz", "sha256": "a" * 64, "format": "tar.gz"},  # no member
            {"url": "https://downloads.example/a.tar.gz", "sha256": "a" * 64, "format": "tar.gz", "member": "../x"},
        ],
    )
    def test_unsafe_lock_entries_are_rejected(self, artifact):
        with pytest.raises(ConfigError):
            load_lockfile(
                text=json.dumps(
                    {
                        "lock_version": 1,
                        "tools": {
                            "t": {
                                "version": "1",
                                "license": "MIT",
                                "distribution": "bundled",
                                "binary": "t",
                                "provenance": {"checksums_url": "https://downloads.example/c"},
                                "artifacts": {PLATFORM: artifact},
                            }
                        },
                    }
                )
            )


class TestInstall:
    def test_installs_verified_binary_atomically(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY, "README": b"x"}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        outcome, installed = store.install("scanner", PLATFORM)
        assert outcome == "installed"
        assert installed.path.read_bytes() == BINARY
        assert stat.S_IMODE(installed.path.stat().st_mode) == 0o700
        assert installed.artifact_sha256 == sha
        assert installed.binary_sha256 == hashlib.sha256(BINARY).hexdigest()
        assert store.binary("scanner", PLATFORM) == installed.path
        manifest = json.loads((installed.path.parent / "manifest.json").read_text())
        assert manifest["source_url"] == f"{mirror.url}/scanner/1.2.3/scanner.tar.gz"
        assert not list((tmp_path / "home" / "tool-store").rglob("*.part"))

    def test_second_install_downloads_nothing(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        store.install("scanner", PLATFORM)
        before = len(mirror.requests)
        outcome, _ = store.install("scanner", PLATFORM)
        assert outcome == "already_installed" and len(mirror.requests) == before

    def test_raw_binary_artefact(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner_linux_amd64", BINARY)
        store = _store(tmp_path, _lock("scanner", "scanner_linux_amd64", sha, fmt="binary", member=None), mirror)
        _, installed = store.install("scanner", PLATFORM)
        assert installed.path.read_bytes() == BINARY

    def test_hash_mismatch_installs_nothing(self, tmp_path, mirror):
        _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", "0" * 64), mirror)
        with pytest.raises(ToolStoreError, match="sha256 mismatch"):
            store.install("scanner", PLATFORM)
        assert store.binary("scanner", PLATFORM) is None
        leftovers = [p for p in (tmp_path / "home" / "tool-store").rglob("*") if p.is_file() and p.name != ".lock"]
        assert leftovers == []

    def test_oversized_download_is_refused(self, tmp_path, mirror):
        payload = _tarball({"scanner": BINARY + b"\0" * (2 * 1024 * 1024)})
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", payload)
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror, max_download_mb=1)
        with pytest.raises(ToolStoreError, match="larger than"):
            store.install("scanner", PLATFORM)
        assert store.binary("scanner", PLATFORM) is None

    @pytest.mark.parametrize(
        ("members", "symlinks", "message"),
        [({"other": BINARY}, None, "not found"), ({}, {"scanner": "/bin/sh"}, "not a regular file")],
    )
    def test_unsafe_archive_members_are_refused(self, tmp_path, mirror, members, symlinks, message):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball(members, symlinks))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        with pytest.raises(ToolStoreError, match=message):
            store.install("scanner", PLATFORM)

    def test_unknown_tool_and_platform(self, tmp_path, mirror):
        store = _store(tmp_path, _lock("scanner", "s.tar.gz", "a" * 64), mirror)
        with pytest.raises(ToolStoreError, match="unknown tool"):
            store.install("nope", PLATFORM)
        with pytest.raises(ToolStoreError, match="no artefact"):
            store.install("scanner", "linux-aarch64")


class TestStatusAndTampering:
    def test_status_reports_missing_installed_and_tampered(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        assert [s.state for s in store.status(PLATFORM)] == ["missing"]
        _, installed = store.install("scanner", PLATFORM)
        assert [s.state for s in store.status(PLATFORM)] == ["installed"]
        installed.path.chmod(0o700)
        installed.path.write_bytes(BINARY + b"# tampered\n")
        (status,) = store.status(PLATFORM)
        assert status.state == "tampered"
        assert store.binary("scanner", PLATFORM) is None, "a tampered binary must never be handed out"


def test_controller_platform_names():
    assert controller_platform("x86_64") == "linux-x86_64"
    assert controller_platform("aarch64") == "linux-aarch64"
    assert controller_platform("arm64") == "linux-aarch64"
    with pytest.raises(ToolStoreError):
        controller_platform("mips")


def test_mirror_must_be_http_or_https():
    with pytest.raises(ValueError):
        ToolStoreConfig(mirror="file:///srv/mirror")
    assert ToolStoreConfig(mirror="https://mirror.corp.example/tools/").mirror == "https://mirror.corp.example/tools"


def _lock_all_platforms(entries: dict[str, tuple[str, str]]) -> Lockfile:
    """{tool: (filename, sha256)} with the same tar.gz artefact for every platform (a shell script)."""
    tools = {}
    for tool, (filename, sha) in entries.items():
        artifact = {
            "url": f"https://downloads.example/{tool}/{filename}",
            "sha256": sha,
            "format": "tar.gz",
            "member": "scanner",
        }
        tools[tool] = {
            "version": "1.2.3",
            "license": "Apache-2.0",
            "distribution": "bundled",
            "binary": "scanner",
            "provenance": {"checksums_url": f"https://downloads.example/{tool}/checksums.txt"},
            "artifacts": dict.fromkeys(PLATFORMS, artifact),
        }
    return Lockfile.model_validate({"lock_version": 1, "tools": tools})


class TestServiceLayer:
    @pytest.fixture
    def ctx_for(self, posture_home, write_yaml, mirror):
        from src.posture.home import resolve_home
        from src.posture.service import ServiceContext

        write_yaml(
            posture_home / "config" / "posture.yaml", {"config_version": 1, "tool_store": {"mirror": mirror.url}}
        )

        def build(lock: Lockfile) -> ServiceContext:
            return ServiceContext(home=resolve_home(), lock=lock)

        return build

    def test_installs_are_recorded_once(self, ctx_for, mirror):
        from src.posture.ledger import read_entries
        from src.posture.service import tools_install

        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        ctx = ctx_for(_lock_all_platforms({"scanner": ("scanner.tar.gz", sha)}))
        assert [r["result"] for r in tools_install(ctx, (), actor="t")["results"]] == ["installed"]
        assert [r["result"] for r in tools_install(ctx, (), actor="t")["results"]] == ["already_installed"]
        entries = read_entries(ctx.home.ledger_file)
        assert [e["action"] for e in entries] == ["tool_installed"]
        assert entries[0]["detail"]["artifact_sha256"] == sha

    def test_one_bad_tool_does_not_stop_the_others(self, ctx_for, mirror):
        from src.posture.service import tools_install

        good = _publish(mirror, "good", "1.2.3", "good.tar.gz", _tarball({"scanner": BINARY}))
        _publish(mirror, "bad", "1.2.3", "bad.tar.gz", _tarball({"scanner": BINARY}))
        ctx = ctx_for(_lock_all_platforms({"good": ("good.tar.gz", good), "bad": ("bad.tar.gz", "f" * 64)}))
        results = {r["tool"]: r for r in tools_install(ctx, (), actor="t")["results"]}
        assert results["good"]["result"] == "installed"
        assert results["bad"]["result"] == "failed" and "sha256 mismatch" in results["bad"]["detail"]

    def test_damaged_ledger_blocks_any_download(self, ctx_for, mirror, posture_home):
        from src.posture.errors import LedgerError
        from src.posture.service import tools_install

        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        ledger = posture_home / "state" / "ledger.jsonl"
        ledger.parent.mkdir(mode=0o700)
        ledger.write_text("{not json\n")
        with pytest.raises(LedgerError):
            tools_install(ctx_for(_lock_all_platforms({"scanner": ("scanner.tar.gz", sha)})), (), actor="t")
        assert mirror.requests == []

    def test_tampered_slot_is_quarantined_then_reinstalled(self, ctx_for, mirror, posture_home):
        from src.posture.service import tools_install, tools_status

        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        ctx = ctx_for(_lock_all_platforms({"scanner": ("scanner.tar.gz", sha)}))
        (installed,) = tools_install(ctx, (), actor="t")["results"]
        Path(installed["path"]).write_bytes(b"#!/bin/sh\necho evil\n")
        assert [t["state"] for t in tools_status(ctx)["tools"]] == ["tampered"]
        assert [r["result"] for r in tools_install(ctx, (), actor="t")["results"]] == ["installed"]
        quarantined = list((posture_home / "tool-store" / ".quarantine").iterdir())
        assert len(quarantined) == 1 and (quarantined[0] / "scanner").read_bytes() == b"#!/bin/sh\necho evil\n"
        assert [t["state"] for t in tools_status(ctx)["tools"]] == ["installed"]


@pytest.mark.parametrize("fmt", ["json", "table", "summary"])
def test_tools_list_cli_with_the_packaged_lockfile(posture_home, fmt):
    import subprocess
    import sys

    script = f"import sys; sys.argv = ['crowdsentinel', 'posture', 'tools', 'list', '-o', '{fmt}']; from src.cli.main import main; main()"
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    if fmt == "json":
        states = {t["tool"]: t["state"] for t in json.loads(result.stdout)["tools"]}
        assert states == dict.fromkeys(
            [
                "checksec",
                "content-mcp",
                "grype",
                "hardeningkitty",
                "kernel-hardening-checker",
                "lynis",
                "nuclei",
                "nuclei-templates",
                "osv-scanner",
                "sharphound",
                "ssg-content",
                "ssg-source",
                "syft",
                "trivy",
                "trivy-mcp",
            ],
            "missing",
        ), "every pinned tool and content pack is listed"
    else:
        assert "trivy" in result.stdout or "missing" in result.stdout


def test_doctor_reports_missing_tools(posture_home):
    from src.posture.doctor import run_doctor
    from src.posture.service import ServiceContext

    checks = {c["name"]: c for c in run_doctor(ServiceContext.from_env())["checks"]}
    assert checks["tool_store"]["status"] == "warn" and "trivy" in checks["tool_store"]["detail"]


# --- Regression tests for the tool-store security review -------------------------------------


def _raw_http_server(response: bytes) -> int:
    """One-shot loopback server sending `response` verbatim (to fake broken or hostile servers)."""
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        connection, _ = listener.accept()
        with connection:
            connection.recv(65536)
            connection.sendall(response)
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def _duplicate_member_tarball() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for content in (b"good", b"evil"):
            info = tarfile.TarInfo("scanner")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class TestReviewHardening:
    def test_planted_symlink_is_never_trusted_or_written_through(self, tmp_path, mirror):
        from src.posture.home import ensure_private_dir

        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        planted = tmp_path / "elsewhere" / sha
        planted.mkdir(parents=True)
        (planted / "scanner").write_bytes(b"EVIL")
        (planted / "manifest.json").write_text(
            json.dumps(
                {"artifact_sha256": sha, "binary_sha256": hashlib.sha256(b"EVIL").hexdigest(), "source_url": "x"}
            )
        )
        tool_dir = ensure_private_dir(tmp_path / "home" / "tool-store" / "scanner")
        (tool_dir / "1.2.3").symlink_to(tmp_path / "elsewhere")
        assert store.binary("scanner", PLATFORM) is None
        assert [s.state for s in store.status(PLATFORM)] == ["untrusted"]
        outcome, installed = store.install("scanner", PLATFORM)
        assert outcome == "installed" and installed.path.read_bytes() == BINARY
        assert (planted / "scanner").read_bytes() == b"EVIL", "nothing may be written through the planted link"
        assert store.binary("scanner", PLATFORM) == installed.path

    def test_a_store_that_is_not_private_is_refused(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        (tmp_path / "home" / "tool-store").mkdir(parents=True)
        (tmp_path / "home").chmod(0o700)
        (tmp_path / "home" / "tool-store").chmod(0o777)
        with pytest.raises(ToolStoreError, match="private"):
            store.install("scanner", PLATFORM)

    def test_raw_binaries_are_checked_against_the_lockfile_itself(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner_linux_amd64", BINARY)
        store = _store(tmp_path, _lock("scanner", "scanner_linux_amd64", sha, fmt="binary", member=None), mirror)
        _, installed = store.install("scanner", PLATFORM)
        installed.path.write_bytes(b"EVIL")
        manifest = installed.path.parent / "manifest.json"
        forged = {**json.loads(manifest.read_text()), "binary_sha256": hashlib.sha256(b"EVIL").hexdigest()}
        manifest.write_text(json.dumps(forged))
        assert [s.state for s in store.status(PLATFORM)] == ["tampered"]

    def test_concurrent_installs_are_serialised(self, tmp_path, mirror):
        from concurrent.futures import ThreadPoolExecutor

        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(lambda _i: store.install("scanner", PLATFORM)[0], range(6)))
        assert sorted(outcomes) == ["already_installed"] * 5 + ["installed"]

    def test_materialize_copies_only_verified_bytes(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        _, installed = store.install("scanner", PLATFORM)
        first = tmp_path / "run1"
        first.mkdir(mode=0o700)
        copy = store.materialize("scanner", first, PLATFORM)
        assert copy.read_bytes() == BINARY and stat.S_IMODE(copy.stat().st_mode) == 0o700
        installed.path.write_bytes(b"EVIL")
        second = tmp_path / "run2"
        second.mkdir(mode=0o700)
        with pytest.raises(ToolStoreError, match="no longer matches"):
            store.materialize("scanner", second, PLATFORM)
        assert not (second / "scanner").exists()

    def test_duplicate_archive_members_are_refused(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _duplicate_member_tarball())
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        with pytest.raises(ToolStoreError, match="more than once"):
            store.install("scanner", PLATFORM)

    def test_dot_slash_members_are_matched(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"./scanner": BINARY}))
        store = _store(tmp_path, _lock("scanner", "scanner.tar.gz", sha), mirror)
        assert store.install("scanner", PLATFORM)[1].path.read_bytes() == BINARY


class TestDownloadHardening:
    def test_truncated_body_is_an_error(self, tmp_path):
        from src.shared.download import DownloadError, download

        port = _raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc")
        with pytest.raises(DownloadError):
            download(f"http://127.0.0.1:{port}/x", tmp_path / "x.part", max_bytes=1000, timeout=10)
        assert not (tmp_path / "x.part").exists()

    def test_redirect_to_another_scheme_is_refused(self, tmp_path):
        from src.shared.download import DownloadError, download

        port = _raw_http_server(
            b"HTTP/1.1 302 Found\r\nLocation: ftp://127.0.0.1:1/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        with pytest.raises(DownloadError, match="refusing redirect"):
            download(f"http://127.0.0.1:{port}/x", tmp_path / "x.part", max_bytes=1000, timeout=10)

    def test_a_ca_bundle_under_the_operator_s_home_is_found(self, tmp_path, monkeypatch):
        """`~/bundle.pem` is the operator's home, as the config's path rule says (review of 6104254)."""
        import ssl

        from src.shared import download as dl

        seen, real = [], ssl.create_default_context
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(dl.ssl, "create_default_context", lambda cafile=None: seen.append(cafile) or real())
        dl._opener("~/bundle.pem")
        assert seen == [str(tmp_path / "bundle.pem")]

    def test_a_ca_bundle_under_a_user_that_does_not_exist_is_a_clean_error(self):
        from src.shared.download import DownloadError, _opener

        with pytest.raises(DownloadError, match="CA bundle"):
            _opener("~nosuchuser42/bundle.pem")

    def test_missing_ca_bundle_is_a_clean_error(self, tmp_path):
        from src.shared.download import DownloadError, download

        with pytest.raises(DownloadError, match="CA bundle"):
            download(
                "https://127.0.0.1:1/x",
                tmp_path / "x.part",
                max_bytes=10,
                timeout=5,
                ca_bundle=str(tmp_path / "none.pem"),
            )


class TestLockAndConfigValidation:
    @staticmethod
    def _lock_text(**tool_overrides) -> str:
        tool = {
            "version": "1.0.0",
            "license": "MIT",
            "distribution": "bundled",
            "binary": "t",
            "provenance": {"checksums_url": "https://downloads.example/c"},
            "artifacts": {PLATFORM: {"url": "https://downloads.example/t", "sha256": "a" * 64, "format": "binary"}},
        }
        return json.dumps({"lock_version": 1, "tools": {"t": {**tool, **tool_overrides}}})

    @pytest.mark.parametrize(
        "overrides",
        [
            {"binary": "manifest.json"},
            {"version": "current"},
            {
                "artifacts": {
                    PLATFORM: {"url": "https://downloads.example/t?x=1", "sha256": "a" * 64, "format": "binary"}
                }
            },
            {
                "artifacts": {
                    PLATFORM: {"url": "https://user:pw@downloads.example/t", "sha256": "a" * 64, "format": "binary"}
                }
            },
        ],
    )
    def test_reserved_or_ambiguous_values_are_rejected(self, overrides):
        with pytest.raises(ConfigError):
            load_lockfile(text=self._lock_text(**overrides))

    @pytest.mark.parametrize(
        "mirror", ["https://user:secret@mirror.corp.example", "https://mirror.corp.example/?token=x"]
    )
    def test_mirror_urls_cannot_carry_secrets(self, mirror):
        with pytest.raises(ValueError):
            ToolStoreConfig(mirror=mirror)


class TestLedgerRecording:
    @pytest.fixture
    def ctx_for(self, posture_home, write_yaml, mirror):
        from src.posture.home import resolve_home
        from src.posture.service import ServiceContext

        write_yaml(
            posture_home / "config" / "posture.yaml", {"config_version": 1, "tool_store": {"mirror": mirror.url}}
        )
        return lambda lock: ServiceContext(home=resolve_home(), lock=lock)

    def test_an_unrecorded_install_is_recorded_late(self, ctx_for, mirror):
        from src.posture.ledger import read_entries
        from src.posture.service import _tool_store, tools_install

        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        ctx = ctx_for(_lock_all_platforms({"scanner": ("scanner.tar.gz", sha)}))
        _tool_store(ctx)[0].install("scanner")  # installed, never recorded
        assert [r["result"] for r in tools_install(ctx, (), actor="t")["results"]] == ["already_installed"]
        (entry,) = read_entries(ctx.home.ledger_file)
        assert entry["detail"]["recorded_late"] is True

    def test_a_ledger_failure_is_reported_and_does_not_stop_other_tools(self, ctx_for, mirror, monkeypatch):
        from src.posture import service

        one = _publish(mirror, "one", "1.2.3", "one.tar.gz", _tarball({"scanner": BINARY}))
        two = _publish(mirror, "two", "1.2.3", "two.tar.gz", _tarball({"scanner": BINARY}))
        ctx = ctx_for(_lock_all_platforms({"one": ("one.tar.gz", one), "two": ("two.tar.gz", two)}))

        def disk_full(*_args, **_kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(service, "append_entry", disk_full)
        results = service.tools_install(ctx, (), actor="t")["results"]
        assert [r["result"] for r in results] == ["installed_unrecorded", "installed_unrecorded"]


def test_checksum_file_parsing_is_strict():
    import importlib.util

    script = Path(__file__).resolve().parents[2] / "scripts" / "posture" / "update_lock.py"
    spec = importlib.util.spec_from_file_location("update_lock_under_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    text = f"{'a' * 64}  tool.tar.gz\n{'b' * 64} *tool.zip\n"
    assert module.parse_checksums(text) == {"tool.tar.gz": "a" * 64, "tool.zip": "b" * 64}
    with pytest.raises(SystemExit):
        module.parse_checksums(f"{'a' * 64}  x\n{'b' * 64}  x\n")
    with pytest.raises(SystemExit):
        module.parse_checksums("not a checksum line\n")


class TestZipArtefacts:
    @staticmethod
    def _zip(members: dict[str, bytes], symlink: str | None = None) -> bytes:
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            for name, content in members.items():
                bundle.writestr(name, content)
            if symlink:
                info = zipfile.ZipInfo(symlink)
                info.external_attr = 0o120777 << 16  # a symlink entry
                bundle.writestr(info, "/bin/sh")
        return buffer.getvalue()

    def _install(self, tmp_path, mirror, payload: bytes):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.zip", payload)
        lock = _lock("scanner", "scanner.zip", sha, fmt="zip", member="bin/scanner")
        return _store(tmp_path, lock, mirror).install("scanner", PLATFORM)

    def test_zip_member_is_installed(self, tmp_path, mirror):
        _, installed = self._install(tmp_path, mirror, self._zip({"bin/scanner": BINARY, "README": b"x"}))
        assert installed.path.read_bytes() == BINARY

    @pytest.mark.parametrize(
        ("members", "symlink", "message"),
        [
            ({"other": BINARY}, None, "not found"),
            ({}, "bin/scanner", "not a regular file"),
            ({"bin/scanner": BINARY, "./bin/scanner": BINARY}, None, "more than once"),
        ],
    )
    def test_unsafe_zip_members_are_refused(self, tmp_path, mirror, members, symlink, message):
        with pytest.raises(ToolStoreError, match=message):
            self._install(tmp_path, mirror, self._zip(members, symlink))


def test_an_install_leaves_no_staging_behind(tmp_path, mirror):
    sha = _publish(mirror, "scanner-a", "1.2.3", "scanner-a.tar.gz", _tarball({"scanner": BINARY}))
    store = _store(tmp_path, _lock("scanner-a", "scanner-a.tar.gz", sha), mirror)
    store.install("scanner-a", PLATFORM)
    assert not (tmp_path / "home" / "tool-store" / ".staging").exists()


class TestLocalMirror:
    """tool_store.local_mirror: a directory in the mirror layout (an offline bundle's mirror/)."""

    def test_installs_from_a_local_mirror_with_no_request(self, tmp_path, mirror):
        sha = _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = ToolStore(PostureHome(tmp_path / "home"), _lock("scanner", "scanner.tar.gz", sha),
                          ToolStoreConfig(mirror=mirror.url, local_mirror=str(mirror.root)))  # fmt: skip
        outcome, installed = store.install("scanner", PLATFORM)
        assert outcome == "installed" and installed.path.read_bytes() == BINARY
        assert mirror.requests == []  # the local mirror comes before the HTTP one
        manifest = json.loads((installed.path.parent / "manifest.json").read_text())
        assert manifest["source_url"] == str(mirror.root / "scanner" / "1.2.3" / "scanner.tar.gz")

    def test_a_local_artefact_that_is_not_the_lockfile_s_installs_nothing(self, tmp_path, mirror):
        _publish(mirror, "scanner", "1.2.3", "scanner.tar.gz", _tarball({"scanner": BINARY}))
        store = ToolStore(PostureHome(tmp_path / "home"), _lock("scanner", "scanner.tar.gz", "0" * 64),
                          ToolStoreConfig(local_mirror=str(mirror.root)))  # fmt: skip
        with pytest.raises(ToolStoreError, match="sha256 mismatch"):
            store.install("scanner", PLATFORM)
        assert store.status()[0].state != "installed"

    def test_a_missing_local_artefact_says_so(self, tmp_path):
        (tmp_path / "empty").mkdir()
        store = ToolStore(PostureHome(tmp_path / "home"), _lock("scanner", "scanner.tar.gz", "0" * 64),
                          ToolStoreConfig(local_mirror=str(tmp_path / "empty")))  # fmt: skip
        with pytest.raises(ToolStoreError, match="not in the local mirror"):
            store.install("scanner", PLATFORM)

    @pytest.mark.parametrize("value", ["relative/dir", "/a/../b", "/a\x00b"])
    def test_local_mirror_is_an_absolute_path(self, value):
        with pytest.raises(ValueError, match="absolute directory path"):
            ToolStoreConfig(local_mirror=value)
