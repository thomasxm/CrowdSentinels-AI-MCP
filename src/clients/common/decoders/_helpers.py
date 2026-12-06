"""Helpers for the decoding operations.

Adapted from chepy 7.6.0 (https://github.com/securisec/chepy, GPL-3.0) by the CrowdSentinel project,
also GPL-3.0. See NOTICE.md in this folder.
Also: b58decode from base58 2.1.1 (MIT), restore/dehex from hexdump 3.3 (public domain),
affine_decipher from pycipher 0.5.2 (MIT), int2byte from six (MIT).
"""

import binascii
import re


class Base45:
    # reference: https://github.com/kirei/python-base45/blob/main/base45/__init__.py
    def __init__(self) -> None:
        self.BASE45_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
        self.BASE45_DICT = {v: i for i, v in enumerate(self.BASE45_CHARSET)}

    # no-test-required: run by from_base45's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
    def b45decode(self, s: bytes | str) -> bytes:
        """Decode base45-encoded string to bytes"""
        try:
            if isinstance(s, str):  # pragma: no cover
                buf = [self.BASE45_DICT[c] for c in s.rstrip("\n")]
            elif isinstance(s, bytes):
                buf = [self.BASE45_DICT[c] for c in s.decode()]
            else:  # pragma: no cover
                raise TypeError("Type must be 'str' or 'bytes'")

            buflen = len(buf)
            if buflen % 3 == 1:  # pragma: no cover
                raise ValueError("Invalid base45 string")

            res = []
            for i in range(0, buflen, 3):
                if buflen - i >= 3:
                    x = buf[i] + buf[i + 1] * 45 + buf[i + 2] * 45 * 45
                    if x > 0xFFFF:  # pragma: no cover
                        raise ValueError
                    res.extend(divmod(x, 256))
                else:
                    x = buf[i] + buf[i + 1] * 45
                    if x > 0xFF:  # pragma: no cover
                        raise ValueError
                    res.append(x)
            return bytes(res)
        except (ValueError, KeyError, AttributeError):  # pragma: no cover
            raise ValueError("Invalid base45 string")


class Base92:
    """
    Reference: https://github.com/Gu-f/py3base92/tree/master
    """

    CHARACTER_SET = r"!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_abcdefghijklmnopqrstuvwxyz{|}"

    @classmethod
    # no-test-required: run by from_base92's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
    def base92_chr(cls, val):
        if val < 0 or val >= 91:  # pragma: no cover
            raise ValueError("val must be in [0, 91)")
        if val == 0:
            return "!"  # pragma: no cover
        elif val <= 61:
            return chr(ord("#") + val - 1)
        else:
            return chr(ord("a") + val - 62)

    @classmethod
    # no-test-required: run by from_base92's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
    def base92_ord(cls, val):
        num = ord(val)
        if val == "!":
            return 0  # pragma: no cover
        elif ord("#") <= num and num <= ord("_"):
            return num - ord("#") + 1
        elif ord("a") <= num and num <= ord("}"):
            return num - ord("a") + 62
        else:  # pragma: no cover
            raise ValueError("val is not a base92 character")

    @classmethod
    # no-test-required: run by from_base92's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
    def b92decode(cls, bstr: str) -> bytes:
        if not isinstance(bstr, str):  # pragma: no cover
            raise TypeError(f"a str object is required, not '{type(bstr)}'")
        bitstr = ""
        resstr = ""
        if bstr == "~":
            return "".encode(encoding="latin-1")

        for i in range(len(bstr) // 2):
            x = cls.base92_ord(bstr[2 * i]) * 91 + cls.base92_ord(bstr[2 * i + 1])
            bitstr += f"{x:013b}"
            while len(bitstr) >= 8:
                resstr += chr(int(bitstr[0:8], 2))
                bitstr = bitstr[8:]
        if len(bstr) % 2 == 1:
            x = cls.base92_ord(bstr[-1])
            bitstr += f"{x:06b}"
            while len(bitstr) >= 8:
                resstr += chr(int(bitstr[0:8], 2))
                bitstr = bitstr[8:]
        return resstr.encode(encoding="latin-1")


class UUEncoderDecoder:
    def __init__(self, data: bytes, header: str = "-"):
        self.data = data
        self.header = header

    # no-test-required: run by from_uuencode's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
    def uudecode(self):
        lines = self.data.strip().split(b"\n")

        # More flexible header check - just look for "begin"
        if len(lines) < 3 or not lines[0].lower().startswith(b"begin"):
            raise ValueError("Invalid UUencode format. Missing header")  # pragma: no cover

        # Find where data actually starts (skip header)
        data_start = 1

        # Find where data ends (before 'end' or backtick line)
        data_end = len(lines)
        for i in range(len(lines) - 1, 0, -1):
            if lines[i].strip().lower() == b"end":
                data_end = i
                break
            if lines[i].strip() == b"`":  # Handle backtick before end  # pragma: no cover
                data_end = i
                break

        data_lines = lines[data_start:data_end]

        decoded_data = []
        for line in data_lines:
            # Skip empty lines and backticks
            if not line.strip() or line.strip() == b"`":
                continue
            try:
                decoded_chunk = binascii.a2b_uu(line)
                decoded_data.append(decoded_chunk)
            except binascii.Error:  # pragma: no cover
                # Skip lines that can't be decoded (like extra backticks)
                continue

        return b"".join(decoded_data)


class Uint1Array:
    # reference https://git.sr.ht/~evanhahn/UTF-21.js
    def __init__(self, bit_length_or_buffer):
        if isinstance(bit_length_or_buffer, int):
            bit_length = bit_length_or_buffer
            self.bit_length = bit_length
            self.bytes = bytearray((bit_length + 7) // 8)
        else:
            buffer = bit_length_or_buffer
            self.bit_length = len(buffer) * 8
            self.bytes = bytearray(buffer)

    @property
    def buffer(self):
        return bytes(self.bytes)

    def get(self, index):
        byte_index = index // 8
        bit_index = index % 8
        byte = self.bytes[byte_index]
        return (byte >> (7 - bit_index)) & 1

    def set(self, index, value):
        byte_index = index // 8
        bit_index = index % 8
        old_byte = self.bytes[byte_index]
        new_byte = old_byte | (value << (7 - bit_index))
        self.bytes[byte_index] = new_byte


# no-test-required: run by from_hex/from_charcode/from_binary/from_octal's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
def detect_delimiter(
    data: str | bytes,
    delimiters: tuple[str | bytes, ...] = (
        "; ",
        ";",
        ". ",
        ".",
        "- ",
        "-",
        "\\",
        ": ",
        ":",
        "/",
        ", ",
        ",",
        " ",
        "\n",
        "\\x",
        "\\0x",
    ),
    default_delimiter: str = "",
) -> str | bytes | None:
    """Detect delimiter

    Args:
        data (Union[str, bytes]): Data
        delimiters (List[Union[str, bytes]], optional): Array of delimiters. Defaults to [" ", ";", ".", "-", "\"].
        default_delimiter (str): The default delimiter

    Returns:
        Union[str, bytes, None]: Delimiter or None if one is not found
    """
    if default_delimiter:
        return default_delimiter

    is_bytes = False
    if isinstance(data, bytes):  # pragma: no cover
        delimiters = [d.encode() for d in delimiters]
        is_bytes = True

    for delimiter in delimiters:
        parts = data.split(delimiter)
        if len(parts) > 1 and all(part.strip() for part in parts):
            return delimiter

    if default_delimiter:  # pragma: no cover
        return default_delimiter.encode() if is_bytes else default_delimiter
    else:
        return None


class _Base64:
    base_64_chars = {
        "standard": "A-Za-z0-9+/=",
        "url_safe": "A-Za-z0-9-_",
        "filename_safe": "A-Za-z0-9+\\-=",
        "itoa64": "./0-9A-Za-z=",
        "xml": "A-Za-z0-9_.",
        # "y64": "A-Za-z0-9._-",
        "z64": "0-9a-zA-Z+/=",
        "radix_64": "0-9A-Za-z+/=",
        # "uuencoding": " -_",
        "xxencoding": "+\\-0-9A-Za-z",
        # "binHex": "!-,-0-689@A-NP-VX-Z[`a-fh-mp-r",
        "rot13": "N-ZA-Mn-za-m0-9+/=",
        "unix_crypt": "./0-9A-Za-z",
        # "atom128": "/128GhIoPQROSTeUbADfgHijKLM+n0pFWXY456xyzB7=39VaqrstJklmNuZvwcdEC",  # pragma: allowlist secret
        # "megan35": "3GHIJKLMNOPQRSTUb=cdefghijklmnopWXYZ/12+406789VaqrstuvwxyzABCDEF5",  # pragma: allowlist secret
        # "zong22": "ZKj9n+yf0wDVX1s/5YbdxSo=ILaUpPBCHg8uvNO4klm6iJGhQ7eFrWczAMEq3RTt2",  # pragma: allowlist secret
        # "hazz15": "HNO4klm6ij9n+J2hyf0gzA8uvwDEq3X1Q7ZKeFrWcVTts/MRGYbdxSo=ILaUpPBC5",  # pragma: allowlist secret
    }

    @staticmethod
    # no-test-required: run by from_base64's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
    def decode_base64(data, alphabet):
        output = []
        i = 0

        # Calculate the necessary padding
        padding_required = (4 - len(data) % 4) % 4
        data += padding_required * "="

        while i < len(data):
            enc1 = alphabet.index(data[i]) if i < len(data) and data[i] != "=" else 0
            i += 1
            enc2 = alphabet.index(data[i]) if i < len(data) and data[i] != "=" else 0
            i += 1
            enc3 = alphabet.index(data[i]) if i < len(data) and data[i] != "=" else 0
            i += 1
            enc4 = alphabet.index(data[i]) if i < len(data) and data[i] != "=" else 0
            i += 1

            chr1 = (enc1 << 2) | (enc2 >> 4)
            chr2 = ((enc2 & 15) << 4) | (enc3 >> 2)
            chr3 = ((enc3 & 3) << 6) | enc4

            if 0 <= chr1 < 256:
                output.append(chr1)
            if 0 <= chr2 < 256 and data[i - 2] != "=":
                output.append(chr2)
            if 0 <= chr3 < 256 and data[i - 1] != "=":
                output.append(chr3)

        return bytes(output)


# no-test-required: run by from_base64's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
def expand_alpha_range(alph_str: str, join_by: str | None = None):
    def expand_range(start, end):
        return [str(x) for x in range(int(start), int(end) + 1)]

    def expand_char_range(start, end):
        return [chr(x) for x in range(ord(start), ord(end) + 1)]

    hold = []
    i = 0
    length = len(alph_str)

    while i < length:
        # Check for numeric ranges
        if i < length - 2 and alph_str[i].isdigit() and alph_str[i + 1] == "-" and alph_str[i + 2].isdigit():
            start = ""
            while i < length and alph_str[i].isdigit():
                start += alph_str[i]
                i += 1
            i += 1  # Skip the '-'
            end = ""
            while i < length and alph_str[i].isdigit():
                end += alph_str[i]
                i += 1
            hold.extend(expand_range(start, end))
        elif i < length - 2 and alph_str[i].isalpha() and alph_str[i + 1] == "-" and alph_str[i + 2].isalpha():
            start = alph_str[i]
            end = alph_str[i + 2]
            hold.extend(expand_char_range(start, end))
            i += 3
        elif i < length - 2 and alph_str[i] == "\\" and alph_str[i + 1] == "-":  # pragma: no cover
            hold.append("-")
            i += 2
        else:
            hold.append(alph_str[i])
            i += 1

    if join_by is not None:
        return join_by.join(hold)
    return hold


# no-test-required: run by xor_bruteforce's chepy 7.6.0 vectors (tests/clients/test_decoders.py)
def hex_chars() -> list:
    """Returns an array of all the hex characters

    Returns:
        list: List of all hex characters
    """
    return [f"{x:02x}" for x in range(256)]


BITCOIN_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"  # pragma: allowlist secret


def b58decode(v, alphabet: bytes = BITCOIN_ALPHABET) -> bytes:
    """Decode a Base58 string (base58 2.1.1's b58decode: leading '1's are zero bytes)."""
    if isinstance(v, str):
        v = v.encode("ascii")
    v = v.rstrip()
    origlen = len(v)
    v = v.lstrip(alphabet[0:1])
    newlen = len(v)
    decode_map = {char: index for index, char in enumerate(alphabet)}
    acc = 0
    try:
        for char in v:
            acc = acc * len(alphabet) + decode_map[char]
    except KeyError as e:
        raise ValueError(f"Invalid character {chr(e.args[0])!r}") from None
    result = []
    while acc > 0:
        acc, mod = divmod(acc, 256)
        result.append(mod)
    return b"\0" * (origlen - newlen) + bytes(reversed(result))


def restore_hexdump(dump: str) -> bytes:
    """Restore binary data from a hex dump (hexdump 3.3's restore: hexdump, Scapy, Far Manager formats)."""
    minhexwidth = 2 * 16
    bytehexwidth = 3 * 16 - 1
    result = b""
    if not isinstance(dump, str):
        raise TypeError("Invalid data for restore")
    for line in dump.strip().split("\n"):
        addrend = line.find(":")
        if 0 < addrend < minhexwidth:
            line = line[addrend + 1 :]
        line = line.lstrip()
        if line[2] == " ":
            sepstart = (2 + 1) * 7 + 2
            sep = line[sepstart : sepstart + 3]
            if sep[:2] == "  " and sep[2:] != " ":
                hexdata = line[: bytehexwidth + 1]
            elif sep[2:] == " ":
                hexdata = line[:sepstart] + line[sepstart + 3 : bytehexwidth + 2]
            else:
                hexdata = line[:bytehexwidth]
            line = hexdata
        result += bytes.fromhex(line)
    return result


def affine_decipher(text: str, a: int = 5, b: int = 9) -> str:
    """Affine decipher (pycipher 0.5.2's Affine(a, b).decipher: non-letters dropped, upper case out)."""
    inva = -1
    for i in range(1, 26, 2):
        if (a * i) % 26 == 1:
            inva = i
    if not 0 <= inva <= 25:
        raise ValueError(f"invalid key: a={a}, no inverse exists (mod 26)")
    out = ""
    for c in re.sub("[^A-Z]", "", text.upper()):
        out += chr(ord("A") + (inva * ((ord(c) - ord("A")) - b)) % 26)
    return out


def int2byte(i: int) -> bytes:
    return bytes((i,))
