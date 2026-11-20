"""Opening a file posture reads only when it is a regular file. The type is checked on the open
descriptor before os.fdopen: fdopen refuses a directory itself (IsADirectoryError), which would
skip the caller's own refusal and leave the descriptor open."""

from __future__ import annotations

import os
import stat
from typing import BinaryIO

# no link followed, no blocking on a FIFO, never a controlling terminal
SAFE_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY


def fdopen_regular(fd: int) -> tuple[BinaryIO, os.stat_result] | None:
    """(the file, its fstat) when `fd` is a regular file; otherwise None, with `fd` closed."""
    try:
        info = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb"), info
