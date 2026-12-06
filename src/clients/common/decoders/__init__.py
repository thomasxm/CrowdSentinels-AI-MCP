"""CrowdSentinel's decoders: every decoding operation chepy 7.6.0 has, inside CrowdSentinel.

Adapted from chepy (https://github.com/securisec/chepy, GPL-3.0); see NOTICE.md in this folder for
what was kept and changed. No chepy dependency: nothing it pins (pyOpenSSL, PGPy) is installed, and
the decoders run on every Python CrowdSentinel supports. Decode only: chepy's file, shell, network,
clipboard and plugin operations, and from_pickle (code execution on hostile input), are not here.
"""

from __future__ import annotations

from typing import Any

from ._compression import Compression
from ._dataformat import DataFormat
from ._encryptionencoding import EncryptionEncoding
from ._utils import Utils


class Decoder(DataFormat, EncryptionEncoding, Compression, Utils):
    """A value (`state`) and the decoding operations that transform it; each returns the Decoder."""


OPERATIONS = frozenset({
    # base encodings
    "from_base16", "from_base32", "from_base36", "from_base45", "from_base58", "from_base62", "from_base64",
    "from_base65536", "from_base85", "from_base91", "from_base92", "from_base",
    # numbers, bytes and text encodings
    "from_hex", "from_hexdump", "from_binary", "from_octal", "from_decimal", "from_charcode", "from_bytes",
    "decode_bytes", "decode_bruteforce", "from_url_encoding", "from_html_entity", "from_punycode",
    "from_quoted_printable", "from_uuencode", "from_utf21", "from_fullwidth", "from_italics", "from_upside_down",
    "from_braille", "from_wingdings", "from_nato", "from_bacon", "from_twin_hex", "from_morse_code",
    "from_letter_number_code", "from_zeckendorf", "cetacean_decode", "sms_decode_multitap", "unescape_string",
    "reverse",
    # ciphers
    "rot_13", "rot_47", "rot_47_bruteforce", "rot_8000", "xor", "xor_bruteforce", "vigenere_decode",
    "affine_decode", "bifid_decode", "railfence_decode", "huffman_decode",
    # formats and compression
    "jwt_decode", "from_messagepack", "from_rison", "gzip_decompress", "zlib_decompress", "bzip_decompress",
    "lzma_decompress", "unzip_one", "unzip_all",
})  # fmt: skip


def decode(operation: str, data: Any, *args: Any, **kwargs: Any) -> Any:
    """Apply one decoding operation to `data` and return the result; `args`/`kwargs` are the
    operation's own (a key, a delimiter, ...). An unknown name is a ValueError; an input the
    operation cannot decode raises what that operation raises."""
    if operation not in OPERATIONS:
        raise ValueError(f"unknown decoding operation: {operation}")
    decoder = Decoder(data)
    getattr(decoder, operation)(*args, **kwargs)
    return decoder.state
