"""CrowdSentinel's decoders (src/clients/common/decoders, adapted from chepy 7.6.0) give chepy's exact
output: 1,525 vectors recorded from real chepy 7.6.0 (its own test suite's calls, and differential
cases made with chepy's encoders). Regenerate them with scripts/dev/chepy_vectors/."""

from __future__ import annotations

import base64
import collections
import gzip
import json
from pathlib import Path

import pytest

from src.clients.common.decoders import OPERATIONS, Decoder, decode

_FIXTURE = Path(__file__).parent / "fixtures" / "chepy_7_6_0_vectors.jsonl.gz"


def _value(tagged: dict):
    kind, value = next(iter(tagged.items()))
    if kind == "b":
        return base64.b64decode(value)
    if kind == "ba":
        return bytearray(base64.b64decode(value))
    if kind in ("s", "v"):
        return value
    if kind == "l":
        return [_value(item) for item in value]
    if kind == "d":
        return {_value(key): _value(item) for key, item in value}
    return ("<repr>", value)  # a value chepy's recorder could only describe


def _vectors() -> dict[str, list[dict]]:
    by_operation: dict[str, list[dict]] = collections.defaultdict(list)
    with gzip.open(_FIXTURE, "rt") as lines:
        for line in lines:
            row = json.loads(line)
            by_operation[row["op"]].append(row)
    return by_operation


VECTORS = _vectors()


# Every decoding operation chepy 7.6.0 has, by name (from_pickle excluded: unpickling runs code).
EXPECTED_OPERATIONS = {
    "from_base16", "from_base32", "from_base36", "from_base45", "from_base58", "from_base62", "from_base64",
    "from_base65536", "from_base85", "from_base91", "from_base92", "from_base", "from_hex", "from_hexdump",
    "from_binary", "from_octal", "from_decimal", "from_charcode", "from_bytes", "decode_bytes", "decode_bruteforce",
    "from_url_encoding", "from_html_entity", "from_punycode", "from_quoted_printable", "from_uuencode", "from_utf21",
    "from_fullwidth", "from_italics", "from_upside_down", "from_braille", "from_wingdings", "from_nato", "from_bacon",
    "from_twin_hex", "from_morse_code", "from_letter_number_code", "from_zeckendorf", "cetacean_decode",
    "sms_decode_multitap", "unescape_string", "reverse", "rot_13", "rot_47", "rot_47_bruteforce", "rot_8000", "xor",
    "xor_bruteforce", "vigenere_decode", "affine_decode", "bifid_decode", "railfence_decode", "huffman_decode",
    "jwt_decode", "from_messagepack", "from_rison", "gzip_decompress", "zlib_decompress", "bzip_decompress",
    "lzma_decompress", "unzip_one", "unzip_all",
}  # fmt: skip


def test_every_operation_has_reference_vectors():
    assert OPERATIONS == EXPECTED_OPERATIONS and len(OPERATIONS) == 62
    assert set(VECTORS) == OPERATIONS
    assert sum(len(rows) for rows in VECTORS.values()) == 1525


@pytest.mark.parametrize("operation", sorted(OPERATIONS))
def test_each_operation_gives_chepy_7_6_0_s_exact_output(operation):
    mismatched = []
    for row in VECTORS[operation]:
        args, kwargs, data = _value(row["args"]), _value(row["kwargs"]), _value(row["in"])
        try:
            got, error = decode(operation, data, *args, **kwargs), None
        except Exception as exc:  # an input the operation rejects: chepy rejected it too, or not
            got, error = None, type(exc).__name__
        if "error" in row:
            if error is None:
                mismatched.append(("chepy raised, we did not", row["in"]))
            continue
        want = _value(row["out"])
        same = got == want or (isinstance(want, tuple) and want[0] == "<repr>" and repr(got)[:200] == want[1])
        if error is not None or not same:
            mismatched.append((error or "different output", row["in"], repr(got)[:80], repr(want)[:80]))
    assert not mismatched, f"{len(mismatched)} of {len(VECTORS[operation])} differ, e.g. {mismatched[0]}"


@pytest.mark.parametrize(
    "removed",
    ["from_pickle", "load_file", "write_to_file", "write_binary", "load_command", "run_script", "http_request",
     "load_from_url", "web", "copy_to_clipboard", "plugins", "load_recipe", "save_recipe", "callback"],
)  # fmt: skip
def test_nothing_reads_files_runs_code_or_reaches_the_network(removed):
    assert not hasattr(Decoder, removed), f"{removed} must not be in CrowdSentinel's decoders"


def test_an_unknown_operation_is_refused():
    with pytest.raises(ValueError, match="unknown decoding operation"):
        decode("load_command", "id")


def test_a_custom_morse_dot_leaves_the_shared_table_alone():
    """chepy changed its shared Morse table in place when given custom dot/dash characters, which
    would corrupt every later decode in a long-running server."""
    assert decode("from_morse_code", "*-*", dot="*") == "R"
    assert decode("from_morse_code", ".-.") == "R"


def test_the_ported_helpers_behave_as_their_libraries():
    """b58decode (base58), restore_hexdump (hexdump), affine_decipher (pycipher), int2byte (six)."""
    from src.clients.common.decoders._helpers import affine_decipher, b58decode, int2byte, restore_hexdump

    assert b58decode("2UDrs31qcWSPi") == b"some data" and b58decode("11") == b"\0\0"
    with pytest.raises(ValueError, match="Invalid character"):
        b58decode("0OIl")
    dump = "00000000: 73 6F 6D 65 20 64 61 74  61                       some data"
    assert restore_hexdump(dump) == b"some data"
    assert affine_decipher("IHHWVC SWFRCP", 5, 8) == "AFFINECIPHER"
    with pytest.raises(ValueError, match="no inverse"):
        affine_decipher("ABC", 2, 1)
    assert int2byte(65) == b"A"


@pytest.mark.parametrize("operation", ["bzip_decompress", "gzip_decompress", "zlib_decompress", "lzma_decompress"])
def test_a_decompression_bomb_is_refused_not_expanded(operation):
    """chepy decompresses without a bound: 242 bytes of bzip2 gave 300 MB in a second. These run on
    hostile input (log fields, decode_command), so output past the bound raises."""
    import bz2
    import gzip as gz
    import lzma
    import zlib

    from src.clients.common.decoders._compression import MAX_DECOMPRESSED

    compress = {"bzip_decompress": bz2.compress, "gzip_decompress": gz.compress, "zlib_decompress": zlib.compress,
                "lzma_decompress": lzma.compress}[operation]  # fmt: skip
    bomb = compress(b"\0" * (MAX_DECOMPRESSED + 1))
    with pytest.raises(ValueError, match="larger than"):
        decode(operation, bomb)
    assert decode(operation, compress(b"small")) == b"small"
