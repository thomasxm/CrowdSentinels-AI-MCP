"""Pinned content packs (src/posture/toolstore/content.py) and the lockfile generator's new paths."""

from __future__ import annotations

import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from src.posture.errors import ToolStoreError
from src.posture.toolstore import content
from src.posture.toolstore.lockfile import ContentPack, Lockfile


def _tarball(path: Path, members: list[tuple[str, str, bytes | str]]) -> str:
    """members: (name, kind file|dir|symlink|fifo, data or link target); returns sha256."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                data = payload if isinstance(payload, bytes) else payload.encode()
                info.size = len(data)
                bundle.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                bundle.addfile(info)
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, str(payload)
                bundle.addfile(info)
            else:
                info.type = tarfile.FIFOTYPE
                bundle.addfile(info)
    path.write_bytes(buffer.getvalue())
    return hashlib.sha256(buffer.getvalue()).hexdigest()


GOOD = [("pack-1.0/", "dir", b""), ("pack-1.0/a.yaml", "file", "id: a"), ("pack-1.0/sub/b.yaml", "file", "id: b"),
        ("pack-1.0/sub/link", "symlink", "b.yaml")]  # fmt: skip


class TestExtract:
    def test_files_under_the_root_and_inside_links_skipped(self, tmp_path):
        _tarball(tmp_path / "p.tgz", GOOD)
        (tmp_path / "out").mkdir()
        assert content.extract(tmp_path / "p.tgz", "pack-1.0", tmp_path / "out") == (2, 1)
        assert (tmp_path / "out" / "sub" / "b.yaml").read_text() == "id: b" and not (
            tmp_path / "out" / "sub" / "link"
        ).exists()

    @pytest.mark.parametrize(
        "member",
        [
            ("other/x", "file", "x"),
            ("/pack-1.0/x", "file", "x"),
            ("pack-1.0/../x", "file", "x"),
            ("pack-1.0/escape", "symlink", "../../etc/passwd"),
            ("pack-1.0/abs", "symlink", "/etc/passwd"),
            ("pack-1.0/pipe", "fifo", b""),
        ],
    )
    def test_anything_else_is_refused(self, tmp_path, member):
        _tarball(tmp_path / "p.tgz", [*GOOD[:2], member])
        (tmp_path / "out").mkdir()
        with pytest.raises(ToolStoreError):
            content.extract(tmp_path / "p.tgz", "pack-1.0", tmp_path / "out")

    def test_size_caps(self, tmp_path, monkeypatch):
        _tarball(tmp_path / "p.tgz", GOOD)
        (tmp_path / "out").mkdir()
        monkeypatch.setattr(content, "MAX_FILES", 1)
        with pytest.raises(ToolStoreError, match="more files"):
            content.extract(tmp_path / "p.tgz", "pack-1.0", tmp_path / "out")


@pytest.fixture
def store(posture_home, tmp_path, monkeypatch):
    from src.posture.service import ServiceContext

    sha = _tarball(tmp_path / "src.tgz", GOOD)
    pack = ContentPack(version="1.0", license="MIT", url="https://example.invalid/pack/v1.0.tar.gz", sha256=sha,
                       root="pack-1.0", pinned="lock-time")  # fmt: skip
    lock = Lockfile(lock_version=1, tools={}, content={"pack": pack})
    fetched = []

    def fake_download(url, destination, *, max_bytes, timeout, ca_bundle=None):
        fetched.append(url)
        data = (tmp_path / "src.tgz").read_bytes()
        destination.write_bytes(data)
        return type("D", (), {"path": destination, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})()

    monkeypatch.setattr(content, "download", fake_download)
    home = ServiceContext.from_env().home
    return content.ContentStore(home, lock, 64, 60, None), fetched, tmp_path


class TestStore:
    def test_install_materialize_and_tamper(self, store, tmp_path):
        cs, fetched, _ = store
        assert cs.status()[0].state == "missing"
        outcome, record = cs.install("pack")
        assert outcome == "installed" and record["files"] == 2
        assert fetched == ["https://example.invalid/pack/v1.0.tar.gz"]
        tree = cs.materialize("pack", tmp_path / "run1")
        assert (tree / "a.yaml").read_text() == "id: a" and not (tree / "sub" / "link").exists()
        assert cs.install("pack")[0] == "already installed" and len(fetched) == 1
        slot = cs._slot("pack", cs._pack("pack"))
        (slot / content.ARCHIVE).write_bytes(b"not the pinned archive")
        with pytest.raises(ToolStoreError, match="does not match the lockfile"):
            cs.materialize("pack", tmp_path / "run2")
        assert cs.status()[0].state == "tampered"
        assert cs.install("pack")[0] == "installed" and (cs.materialize("pack", tmp_path / "run3") / "a.yaml").exists()

    def test_a_slot_missing_its_archive_is_reinstalled(self, store):
        cs, fetched, _ = store
        cs.install("pack")
        (cs._slot("pack", cs._pack("pack")) / content.ARCHIVE).unlink()
        assert cs.status()[0].state == "missing"
        assert cs.install("pack")[0] == "installed" and len(fetched) == 2 and cs.status()[0].state == "installed"

    def test_a_writable_chain_is_refused(self, store, tmp_path):
        cs, _, _ = store
        cs.install("pack")
        slot = cs._slot("pack", cs._pack("pack"))
        slot.chmod(0o777)
        with pytest.raises(ToolStoreError, match="group/world-writable"):
            cs.materialize("pack", tmp_path / "run")

    def test_materialize_needs_an_empty_destination(self, store, tmp_path):
        cs, _, _ = store
        cs.install("pack")
        cs.materialize("pack", tmp_path / "run")
        with pytest.raises(ToolStoreError, match="not empty"):
            cs.materialize("pack", tmp_path / "run")

    def test_concurrent_installs_are_serialised(self, store):
        import threading

        cs, fetched, _ = store
        outcomes, errors = [], []

        def install():
            try:
                outcomes.append(cs.install("pack")[0])
            except Exception as exc:  # noqa: BLE001 - the test reports any failure
                errors.append(exc)

        threads = [threading.Thread(target=install) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors and sorted(outcomes) == ["already installed"] * 3 + ["installed"] and len(fetched) == 1

    def test_a_download_that_does_not_match_the_pin_is_refused(self, store, tmp_path):
        cs, _, src = store
        _tarball(src / "src.tgz", GOOD[:2])  # different bytes than pinned
        with pytest.raises(ToolStoreError, match="is not the pinned"):
            cs.install("pack")
        with pytest.raises(ToolStoreError, match="not installed"):
            cs.materialize("pack", tmp_path / "run")

    def test_the_mirror_is_used_when_configured(self, store):
        cs, fetched, _ = store
        cs.mirror = "http://127.0.0.1:8899/"
        cs.install("pack")
        assert fetched == ["http://127.0.0.1:8899/pack/1.0/v1.0.tar.gz"]


def test_content_pack_validation():
    from pydantic import ValidationError

    good = {"version": "1.0", "license": "MIT", "url": "https://example.invalid/x.tar.gz", "sha256": "a" * 64,
            "root": "x-1.0", "pinned": "lock-time"}  # fmt: skip
    ContentPack(**good)
    for bad in (
        {"sha256": "abc"},
        {"url": "http://example.invalid/x.tar.gz"},
        {"url": "https://example.invalid/"},
        {"url": "https://example.invalid/x.tar.gz?token=1"},
        {"root": "../x"},
        {"pinned": "trust-me"},
    ):
        with pytest.raises(ValidationError):
            ContentPack(**{**good, **bad})


class TestGenerator:
    def _module(self):
        import importlib.util

        path = Path(__file__).resolve().parents[2] / "scripts" / "posture" / "update_lock.py"
        spec = importlib.util.spec_from_file_location("update_lock", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_sha512_checksum_files(self):
        module = self._module()
        assert module.parse_checksums(f"{'ab' * 64}  checksec.tar.gz\n", 128) == {"checksec.tar.gz": "ab" * 64}
        with pytest.raises(SystemExit):
            module.parse_checksums(f"{'ab' * 32}  checksec.tar.gz\n", 128)

    def test_content_must_match_the_published_checksum(self, monkeypatch):
        module = self._module()
        data = b"templates"
        good = hashlib.sha256(data).hexdigest()

        def fetch(url, limit):
            return data if url.endswith(".tar.gz") else f"{good}  nuclei-templates-1.0.tar.gz\n".encode()

        monkeypatch.setattr(module, "_fetch", fetch)
        spec = {"repo": "projectdiscovery/nuclei-templates", "version": "1.0", "license": "MIT", "tag": "v{v}",
                "checksums": "nuclei-templates-{v}_checksums.txt", "checksum_name": "nuclei-templates-{v}.tar.gz"}  # fmt: skip
        entry = module._content_entry(spec)
        assert (
            entry["pinned"] == "upstream-checksums"
            and entry["sha256"] == good
            and entry["root"] == "nuclei-templates-1.0"
        )
        monkeypatch.setattr(
            module,
            "_fetch",
            lambda url, limit: data if url.endswith(".tar.gz") else b"0" * 64 + b"  nuclei-templates-1.0.tar.gz\n",
        )
        with pytest.raises(SystemExit, match="is not the one"):
            module._content_entry(spec)


class TestArchiveDamage:
    def test_duplicates_and_damaged_archives_are_tool_store_errors(self, tmp_path):
        _tarball(tmp_path / "dup.tgz", [*GOOD[:2], ("pack-1.0/a.yaml", "file", "again")])
        _tarball(tmp_path / "under.tgz", [*GOOD[:2], ("pack-1.0/a.yaml/x", "file", "x")])
        full = (tmp_path / "dup.tgz").read_bytes()
        (tmp_path / "cut.tgz").write_bytes(full[: len(full) // 2])
        (tmp_path / "plain.tgz").write_bytes(b"this is not gzip at all")
        for name in ("dup.tgz", "under.tgz", "cut.tgz", "plain.tgz"):
            out = tmp_path / f"out-{name}"
            out.mkdir()
            with pytest.raises(ToolStoreError):
                content.extract(tmp_path / name, "pack-1.0", out)

    def test_hard_links_are_judged_from_the_archive_top(self, tmp_path):
        def with_link(target):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
                data = b"id: a"
                info = tarfile.TarInfo("pack-1.0/a.yaml")
                info.size = len(data)
                bundle.addfile(info, io.BytesIO(data))
                link = tarfile.TarInfo("pack-1.0/sub/hard")
                link.type, link.linkname = tarfile.LNKTYPE, target
                bundle.addfile(link)
            return buffer.getvalue()

        (tmp_path / "in.tgz").write_bytes(with_link("pack-1.0/a.yaml"))
        (tmp_path / "out.tgz").write_bytes(with_link("../../etc/passwd"))
        (tmp_path / "o1").mkdir()
        (tmp_path / "o2").mkdir()
        assert content.extract(tmp_path / "in.tgz", "pack-1.0", tmp_path / "o1") == (1, 1)
        with pytest.raises(ToolStoreError):
            content.extract(tmp_path / "out.tgz", "pack-1.0", tmp_path / "o2")


class TestChainRepair:
    def test_a_world_writable_version_directory_is_made_private(self, store, tmp_path):
        cs, fetched, _ = store
        cs.install("pack")
        version_dir = cs._slot("pack", cs._pack("pack")).parent
        version_dir.chmod(0o777)
        assert cs.status()[0].state == "tampered"
        assert cs.install("pack")[0] == "installed" and cs.status()[0].state == "installed"
        assert version_dir.stat().st_mode & 0o777 == 0o700 and len(fetched) == 2

    def test_a_symlinked_directory_is_replaced_never_followed(self, store, tmp_path):
        cs, _, _ = store
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        pack_dir = cs._slot("pack", cs._pack("pack")).parent.parent
        for directory in (pack_dir.parent.parent, pack_dir.parent):  # tool-store/, tool-store/content/
            directory.mkdir(exist_ok=True, mode=0o700)
        pack_dir.symlink_to(elsewhere)
        assert cs.install("pack")[0] == "installed"
        assert not pack_dir.is_symlink() and not any(elsewhere.iterdir())


@pytest.mark.parametrize("version", [".", "..", "-1", ""])
def test_a_version_is_never_a_special_path_part(version):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ContentPack(version=version, license="MIT", url="https://example.invalid/x.tar.gz", sha256="a" * 64,
                    root="x-1.0", pinned="lock-time")  # fmt: skip
