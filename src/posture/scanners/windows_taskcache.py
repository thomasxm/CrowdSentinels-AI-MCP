"""The actions of a scheduled task as the Task Scheduler caches them in the registry
(HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{id} `Actions`),
for the tasks the scan identity may not open through the Task Scheduler itself
(scanners/windows_autostart.py).

The value is little-endian: a 16-bit version, then (version 2 and later) the principal's name as a
32-bit byte length and UTF-16 text, then the actions, each a 16-bit kind and an id string: 0x6666
runs a program (program, arguments, working folder; version 3 adds a 16-bit field), 0x7777 starts
a COM handler (a 16-byte class id and a data string). Any other kind (the retired mail and
message actions included), or a value that ends early, is not read (None: said by the caller,
never guessed).
"""

from __future__ import annotations

import base64
import binascii
import struct
import uuid
from dataclasses import dataclass

MAX_ACTIONS = 32  # Windows allows 32 actions per task
MAX_TEXT = 65536  # bytes of one string
_EXEC, _COM = 0x6666, 0x7777


@dataclass(frozen=True)
class Action:
    program: str | None = None  # run a program: its path, arguments and working folder
    arguments: str = ""
    folder: str = ""
    handler: str | None = None  # start a COM handler: its class id


class _Short(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise _Short
        chunk = self.data[self.at : self.at + size]
        self.at += size
        return chunk

    def u16(self) -> int:
        return int(struct.unpack("<H", self.take(2))[0])

    def text(self) -> str:
        size = int(struct.unpack("<I", self.take(4))[0])
        if size > MAX_TEXT or size % 2:
            raise _Short
        return self.take(size).decode("utf-16-le", "replace").rstrip("\x00")

    def done(self) -> bool:
        return self.at >= len(self.data)


def actions(encoded: str | None) -> tuple[str, list[Action]] | None:
    """(the principal's name, the task's actions) from the base64 `Actions` value; None when the
    value is missing or cannot be read."""
    if not isinstance(encoded, str) or not encoded:
        return None
    try:
        reader = _Reader(base64.b64decode(encoded, validate=True))
        version = reader.u16()
        if version not in (1, 2, 3):
            return None
        principal = reader.text() if version >= 2 else ""
        found: list[Action] = []
        while not reader.done():
            if len(found) >= MAX_ACTIONS:
                return None
            kind = reader.u16()
            reader.text()  # the action's id
            if kind == _EXEC:
                program, arguments, folder = reader.text(), reader.text(), reader.text()
                if version >= 3:
                    reader.take(2)
                found.append(Action(program=program, arguments=arguments, folder=folder))
            elif kind == _COM:
                handler = str(uuid.UUID(bytes_le=reader.take(16)))
                reader.text()  # its data
                found.append(Action(handler=f"{{{handler.upper()}}}"))
            else:  # mail, message (retired) or a kind posture does not know: their layout is not read
                return None
        return principal, found
    except (_Short, binascii.Error, ValueError, struct.error):
        return None
