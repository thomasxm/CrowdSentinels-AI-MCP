"""The decoders' state and its conversions (bytes, str, int, a file object): chepy's own helpers.

Adapted from chepy 7.6.0 (https://github.com/securisec/chepy, GPL-3.0) by the CrowdSentinel project,
also GPL-3.0. See NOTICE.md in this folder.
Changes: only the state and the conversion helpers are kept; chepy's states/buffers/registers, recipe
stack, file, web, clipboard, shell and plugin methods are removed.
"""

import io
import struct
from typing import Any


class ChepyCore:
    """One value (the state) that the decoding operations transform in place."""

    def __init__(self, data: Any):
        self.states = {0: data}
        self._current_index = 0

    @property
    def state(self):
        return self.states[self._current_index]

    @state.setter
    def state(self, val):
        self.states[self._current_index] = val

    def _load_as_file(self) -> object:
        """This method is used when a function or a method expects
        a file path to load a file. Instead of passing a file path,
        this method allows passing an io.BytesIO object instead.

        Returns:
            object: io.BytesIO object
        """
        return io.BytesIO(self._convert_to_bytes())

    def _convert_to_bytes(self) -> bytes:
        """This method is used to coerce the current object in
        the state variable into a bytes. The method should be
        called inside any method that operates on a string object
        instead of calling `self.state` directly to avoid errors.

        Raises:
            NotImplementedError: If type coercian isn't available
                for the current state type.
        """
        if isinstance(self.state, bytes):
            return self.state
        elif isinstance(self.state, str):
            return self.state.encode()
        elif isinstance(self.state, (int, dict, list, bool)):
            return str(self.state).encode()
        elif isinstance(self.state, bytearray):
            return bytes(self.state)
        elif isinstance(self.state, float):
            return bytearray(struct.pack("f", self.state))
        else:  # pragma: no cover
            # todo check more types here
            raise NotImplementedError

    def _to_bytes(self, data: Any) -> bytes:  # pragma: no cover
        """This method is used to coerce data to bytes. The method should be
        called inside any method that operates on a string object
        instead of calling `self.state` directly to avoid errors.

        Raises:
            NotImplementedError: If type coercian isn't available
                for the current state type.
        """
        if isinstance(data, bytes):
            return data
        elif isinstance(data, str):
            return data.encode()
        elif isinstance(data, (int, dict, list, bool)):
            return str(data).encode()
        elif isinstance(data, bytearray):
            return bytes(data)
        elif isinstance(data, float):
            return bytearray(struct.pack("f", data))
        else:  # pragma: no cover
            # todo check more types here
            raise NotImplementedError

    def _convert_to_bytearray(self) -> bytearray:
        """Attempts to coerce the current state into a
        `bytesarray` object
        """
        return bytearray(self._convert_to_bytes())

    def _convert_to_str(self) -> str:
        """This method is used to coerce the current object in
        the state variable into bytes. The method should be
        called inside any method that operates on a bytes object
        instead of calling `self.state` directly to avoid errors.

        Raises:
            NotImplementedError: If type coercian isn't available
                for the current state type.
        """
        if isinstance(self.state, bytes):
            return self.state.decode()
        elif isinstance(self.state, str):
            return self.state
        elif isinstance(self.state, (int, dict, list, bool)):
            return str(self.state)
        elif isinstance(self.state, bytearray):
            return bytearray(self.state).decode()
        elif isinstance(self.state, float):  # pragma: no cover
            return format(self.state, "f")
        else:  # pragma: no cover
            # todo check more types here
            raise NotImplementedError

    def _str_to_bytes(self, s: str) -> bytes:  # pragma: no cover
        """Converts a str to bytes

        Args:
            s (str): String

        Returns:
            bytes: Bytes
        """
        if s is None:
            return s
        if isinstance(s, bytes):
            return s
        return s.encode()

    def _bytes_to_str(self, s: bytes) -> str:  # pragma: no cover
        """Converts a bytes to str

        Args:
            s (str): String

        Returns:
            str: String
        """
        if s is None:
            return s
        if isinstance(s, bytes):
            return s.decode()
        return s

    def _convert_to_int(self) -> int:
        """This method is used to coerce the current object in
        the state variable into an int. The method should be
        called inside any method that operates on a int types
        instead of calling `self.state` directly to avoid errors.

        Raises:
            NotImplementedError: If type coercian isn't available
                for the current state type.
        """
        if isinstance(self.state, int):
            return self.state
        elif isinstance(self.state, (str, bytes)):
            return int(self.state)
        else:  # pragma: no cover
            raise NotImplementedError

    @property
    def o(self):
        """Get the final output

        Returns:
            Any: Final output
        """
        if isinstance(self.state, str):
            return self.state.encode()
        return self.state
