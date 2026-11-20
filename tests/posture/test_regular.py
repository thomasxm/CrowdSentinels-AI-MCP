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
    from src.posture.errors import StoreError
    from src.posture.executors import semaphore
    from src.posture.remediation import windows_plan
    from src.posture.store import client
    from src.posture.toolstore import sources
    from src.shared.download import DownloadError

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
        (lambda: client.read_api_key(tmp_path), StoreError),
        (lambda: sources._copy(tmp_path, tmp_path / "out", 10), DownloadError),
        (lambda: windows_plan._checked_file(_update_named_dir(tmp_path)), None),
    ]


def _update_named_dir(tmp_path: Path) -> Path:
    """A directory named like a catalog update file (UPDATE_FILE), as a planted one would be."""
    from src.posture.remediation import windows_plan

    name = "windows10.0-kb5031234-x64_0123456789abcdef0123456789abcdef01234567.msu"
    assert windows_plan.UPDATE_FILE.fullmatch(name), "the name must match for the reader to open it"
    folder = tmp_path / name
    folder.mkdir(exist_ok=True)
    return folder


@pytest.mark.parametrize("index", range(11))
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


@pytest.mark.parametrize("reader", ["kernel", "lynis", "bloodhound_collect"])
def test_the_readers_that_gained_o_nonblock_refuse_a_fifo_without_blocking(tmp_path, reader):
    """These opened without O_NONBLOCK: a FIFO with no writer blocked them for ever."""
    import signal

    from src.posture import bloodhound_collect, kernel, lynis

    collected = tmp_path / "collected"
    (collected / "h1").mkdir(parents=True)
    for name in ("collection.zip", "report.dat"):
        os.mkfifo(collected / "h1" / name)
    os.mkfifo(tmp_path / "fifo")
    host, fetched = SimpleNamespace(name="h1"), {"fetch": {"failed": False}}
    calls = {"kernel": lambda: kernel._read_capped(tmp_path / "fifo", 10),
             "lynis": lambda: lynis._report(collected, host, fetched),
             "bloodhound_collect": lambda: bloodhound_collect._collection(collected, host, fetched)}  # fmt: skip
    signal.alarm(5)  # a regression blocks: the alarm fails the test instead of hanging the run
    try:
        assert calls[reader]() is None
    finally:
        signal.alarm(0)
