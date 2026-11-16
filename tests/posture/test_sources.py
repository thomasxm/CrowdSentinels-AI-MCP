"""Where a pinned artefact comes from (src/posture/toolstore/sources.py)."""

from __future__ import annotations

import hashlib
import os
import stat

import pytest

from src.posture.toolstore import sources
from src.shared.download import DownloadError


class TestLocation:
    def test_local_then_mirror_then_upstream(self):
        assert sources.location("/m", "https://mirror", "t/1/f.tgz", "https://up/f.tgz") == "/m/t/1/f.tgz"
        assert sources.location(None, "https://mirror", "t/1/f.tgz", "https://up/f.tgz") == "https://mirror/t/1/f.tgz"
        assert sources.location(None, None, "t/1/f.tgz", "https://up/f.tgz") == "https://up/f.tgz"

    @pytest.mark.parametrize("relative", ["../x", "t/../../x", "/etc/passwd", "", "t//f", "t/./f"])
    def test_a_path_out_of_the_mirror_is_refused(self, relative):
        with pytest.raises(DownloadError, match="not a mirror path"):
            sources.location("/m", None, relative, "https://up/f")


class TestFetch:
    def test_copies_a_local_file_privately_with_its_digest(self, tmp_path):
        (tmp_path / "a").write_bytes(b"artefact")
        got = sources.fetch(str(tmp_path / "a"), tmp_path / "out", max_bytes=100, timeout=5, ca_bundle=None)
        assert got.sha256 == hashlib.sha256(b"artefact").hexdigest() and got.size == 8
        assert (tmp_path / "out").read_bytes() == b"artefact"
        assert stat.S_IMODE((tmp_path / "out").stat().st_mode) == 0o600

    @pytest.mark.parametrize("kind", ["link", "directory", "missing", "large", "fifo"])
    def test_refuses_and_leaves_nothing(self, tmp_path, kind):
        source = tmp_path / "src"
        if kind == "link":
            (tmp_path / "real").write_bytes(b"x")
            os.symlink(tmp_path / "real", source)
        elif kind == "directory":
            source.mkdir()
        elif kind == "large":
            source.write_bytes(b"x" * 101)
        elif kind == "fifo":  # refused at once, never blocking on a reader-less pipe
            os.mkfifo(source)
        with pytest.raises(DownloadError):
            sources.fetch(str(source), tmp_path / "out", max_bytes=100, timeout=5, ca_bundle=None)
        assert not (tmp_path / "out").exists()

    def test_an_existing_destination_is_neither_written_nor_removed(self, tmp_path):
        (tmp_path / "a").write_bytes(b"new")
        (tmp_path / "out").write_bytes(b"someone else's")
        with pytest.raises(DownloadError, match="already exists"):
            sources.fetch(str(tmp_path / "a"), tmp_path / "out", max_bytes=100, timeout=5, ca_bundle=None)
        assert (tmp_path / "out").read_bytes() == b"someone else's"

    def test_a_url_is_downloaded(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setattr(sources, "download", lambda url, dest, **kw: calls.append((url, kw)) or "fetched")
        assert sources.fetch("https://up/f", tmp_path / "o", max_bytes=9, timeout=5, ca_bundle="/ca") == "fetched"
        assert calls == [("https://up/f", {"max_bytes": 9, "timeout": 5, "ca_bundle": "/ca"})]
