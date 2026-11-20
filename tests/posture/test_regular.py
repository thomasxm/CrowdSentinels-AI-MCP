"""Files posture reads only when regular (src/posture/regular.py): the type is checked on the open
descriptor before os.fdopen, which refuses a directory itself and would leave the descriptor open
(review of b08c135: eight readers had that order)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.posture.regular import SAFE_READ, fdopen_regular

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="counts /proc/self/fd")


def _open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def test_a_regular_file_is_opened_with_its_fstat(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    opened = fdopen_regular(os.open(path, SAFE_READ))
    assert opened is not None
    handle, info = opened
    with handle:
        assert handle.read() == b"abc" and info.st_size == 3


def test_anything_else_is_none_and_its_descriptor_closed(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    before = _open_fds()
    for path in (tmp_path, fifo):
        assert fdopen_regular(os.open(path, SAFE_READ)) is None
    assert _open_fds() == before


def test_a_link_is_never_followed(tmp_path):
    (tmp_path / "target").write_bytes(b"x")
    (tmp_path / "link").symlink_to(tmp_path / "target")
    with pytest.raises(OSError):
        os.open(tmp_path / "link", SAFE_READ)


def _readers(tmp_path: Path):
    """Each reader that had the old order, called on a directory: (call, its refusal or None)."""
    from src.posture import bloodhound, bloodhound_collect, bundle, kernel, lynis, upstreams, vex
    from src.posture.executors import semaphore

    host = SimpleNamespace(name="h1")
    collected = tmp_path / "collected"
    (collected / "h1" / "collection.zip").mkdir(parents=True)
    (collected / "h1" / "report.dat").mkdir(parents=True)
    fetched = {"fetch": {"failed": False}}
    return [
        (lambda: bundle._read_regular(tmp_path, "manifest"), bundle.BundleError),
        (lambda: upstreams.copy_verified(tmp_path, tmp_path / "out", "0" * 64), upstreams.UpstreamError),
        (lambda: semaphore.read_token(str(tmp_path)), semaphore.SemaphoreError),
        (lambda: bloodhound.read_token(str(tmp_path)), bloodhound.BloodHoundError),
        (lambda: vex.read_document(tmp_path), vex.ExceptionError),
        (lambda: kernel._read_capped(tmp_path, 10), None),
        (lambda: bloodhound_collect._collection(collected, host, fetched), None),
        (lambda: lynis._report(collected, host, fetched), None),
    ]


@pytest.mark.parametrize("index", range(8))
def test_each_reader_refuses_a_directory_with_its_own_reason_and_leaves_no_file_open(tmp_path, index):
    call, refusal = _readers(tmp_path)[index]
    before = _open_fds()
    for _ in range(3):
        if refusal is None:
            assert call() is None
        else:
            with pytest.raises(refusal, match="not a regular file"):
                call()
    assert _open_fds() == before
