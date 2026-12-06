"""compression: decoding operations from chepy 7.6.0, kept as chepy has them.

Adapted from chepy (https://github.com/securisec/chepy, GPL-3.0) by the CrowdSentinel project, also
GPL-3.0. Changes: only the decoding operations are kept (see NOTICE.md in this folder); chepy's
recipe decorator, file/shell/network/clipboard/plugin operations and from_pickle are removed.
"""

import bz2
import gzip
import io
import lzma
import zipfile
import zlib
from typing import TypeVar

from ._core import ChepyCore

# Decompression is bounded (chepy's is not): 242 bytes of bzip2 expand to 300 MB, and these run on
# hostile input (log fields, decode_command). Past the bound an operation raises instead of growing.
MAX_DECOMPRESSED = 16 * 1024 * 1024
MAX_ZIP_MEMBERS = 1024


def _bounded_read(stream) -> bytes:
    """Read a decompressing file object to its end, at most MAX_DECOMPRESSED bytes."""
    with stream:
        out = stream.read(MAX_DECOMPRESSED + 1)
    if len(out) > MAX_DECOMPRESSED:
        raise ValueError(f"decompressed output is larger than {MAX_DECOMPRESSED} bytes")
    return out


def _bounded_zlib(data: bytes) -> bytes:
    """zlib.decompress with an output bound: one zlib stream; a truncated one is an error, as in zlib."""
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, MAX_DECOMPRESSED + 1)
    if len(out) > MAX_DECOMPRESSED or decompressor.unconsumed_tail:
        raise ValueError(f"decompressed output is larger than {MAX_DECOMPRESSED} bytes")
    if not decompressor.eof:
        raise zlib.error("Error -5 while decompressing data: incomplete or truncated stream")
    return out


def _bounded_zip_members(archive: zipfile.ZipFile, names: list) -> list[bytes]:
    """Each member's bytes, every one and all together within MAX_DECOMPRESSED (a header's sizes are
    not trusted: each read is bounded too)."""
    if len(names) > MAX_ZIP_MEMBERS:
        raise ValueError(f"the archive has more than {MAX_ZIP_MEMBERS} members")
    members, total = [], 0
    for name in names:
        with archive.open(name) as member:
            data = member.read(MAX_DECOMPRESSED + 1 - total)
        total += len(data)
        if total > MAX_DECOMPRESSED:
            raise ValueError(f"decompressed output is larger than {MAX_DECOMPRESSED} bytes")
        members.append(data)
    return members


CompressionT = TypeVar("CompressionT", bound="Compression")


class Compression(ChepyCore):
    def __init__(self, *data):
        super().__init__(*data)

    def unzip_one(self, file: str, password: str = None) -> CompressionT:
        """Unzip one file from zipfile

        Use zip_list_files to get all the filenames within the zip archive

        Args:
            file (str): Required. Path of file inside the archive
            password (str, optional): Password if zip is encrypted. Defaults to None.

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> c = Chepy("/path/to/zip.zip").load_file()
            >>> c.zip_info()
            ['somefile.txt', 'some_dir/some_file'...]
            >>> c.unzip_one("somefile.txt")
            b"Hello World!"
        """
        z = zipfile.ZipFile(self._load_as_file())
        if password is not None:
            z.setpassword(password.encode())
        self.state = _bounded_zip_members(z, [file])[0]
        z.close()
        return self

    def unzip_all(self, password: str = None) -> CompressionT:
        """Unzip all files from zipfile into the state

        Args:
            password (str, optional): Password if zip is encrypted. Defaults to None.

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> c = Chepy("/path/to/zip.zip").load_file()
            >>> c.unzip_all()
            [b"Hello World!", b"haha"]
        """
        z = zipfile.ZipFile(self._load_as_file())
        if password is not None:
            z.setpassword(password.encode())
        self.state = _bounded_zip_members(z, z.infolist())
        z.close()
        return self

    def gzip_decompress(self) -> CompressionT:
        """Decompress a gzip archive

        Returns:
            Chepy: The Chepy object.
        """
        self.state = _bounded_read(gzip.GzipFile(fileobj=io.BytesIO(self._convert_to_bytes())))
        return self

    def bzip_decompress(self) -> CompressionT:
        """Decompress a bz2 archive

        Returns:
            Chepy: The Chepy object.
        """
        self.state = _bounded_read(bz2.BZ2File(io.BytesIO(self._convert_to_bytes())))
        return self

    def zlib_decompress(self) -> CompressionT:
        """Zlib decompression

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> c = Chepy("789c0580a10d000008c35ee1b9ca05c104e737b761ca5711e8039a")
            >>> c.hex_to_bytes()
            >>> c.zlib_decompress()
            >>> c.out
            b"some text"
        """
        self.state = _bounded_zlib(self._convert_to_bytes())
        return self

    def lzma_decompress(self) -> CompressionT:
        """Decompress lzma compressed data

        Returns:
            Chepy: The Chepy object.
        """
        self.state = _bounded_read(lzma.LZMAFile(io.BytesIO(self._convert_to_bytes())))
        return self
