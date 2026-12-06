"""Deobfuscate encoded command lines so hidden IoCs become recoverable.

Real intrusions hide their C2/URLs inside encodings the SIEM stores verbatim — most commonly a
PowerShell ``-EncodedCommand`` (base64 of UTF-16LE), but also ``FromBase64String``, base64->gzip,
bare base64 pipes, and hex. Plaintext hunting and IoC extraction never see the inner indicators
(a live investigation missed a C2 ``10.50.1.99`` for exactly this reason).

This module peels those layers with the **Python standard library** first (``base64``/``zlib``/
``codecs``/``binascii``) — no Node, no CyberChef. For the long tail (XOR, ROT, the other base
alphabets, URL/HTML/char-code encodings, classical ciphers, ...) it uses CrowdSentinel's own
decoders (src/clients/common/decoders: every decoding operation chepy 7.6.0 has, built in), and
keeps a long-tail result only when it reveals new evidence. Decode-only: nothing here executes or
evaluates decoded content, and output is bounded (depth + bytes + input caps) so a decompression
bomb or a huge field can't hang or exhaust memory.

Design: docs/superpowers/plans/2026-07-19-deobfuscate-encoded-iocs-plan.md
"""

from __future__ import annotations

import base64
import binascii
import re
import time
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from src.clients.common import decoders

# ── candidate extractors ────────────────────────────────────────────────────
# PowerShell -e / -enc / -EncodedCommand <base64>  (any -e* prefix PowerShell accepts)
_PS_ENC = re.compile(r"-e[a-z]*\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
# [Convert]::FromBase64String('<base64>') / FromBase64String("<base64>")
_FROM_B64 = re.compile(r"FromBase64String\s*\(\s*['\"]([A-Za-z0-9+/=]+)['\"]", re.IGNORECASE)
# a standalone base64-looking token (len a multiple of 4, long enough to be payload)
_BARE_B64 = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/])")
# contiguous hex blob (\x.. sequences or a long hex run)
_HEX = re.compile(r"(?:(?:\\x|0x)?[0-9a-fA-F]{2}){8,}")

_PRINTABLE_MIN = 0.85  # a decode is accepted only if this fraction of chars is printable
# A run of ASCII printable chars — the fingerprint of a real recovered command (a URL, cmdlet,
# or IP is ASCII by definition). Used to reject base64 garbage that merely decodes to printable
# CJK when reinterpreted as UTF-16LE.
_ASCII_RUN = re.compile(r"[\x20-\x7e]{4,}")


@dataclass(frozen=True)
class DeobLayer:
    """One decode step: how it was decoded and what came out."""

    recipe: str
    text: str


@dataclass(frozen=True)
class DeobResult:
    original: str
    layers: tuple[DeobLayer, ...]

    @property
    def decoded(self) -> bool:
        return bool(self.layers)

    @property
    def recipe(self) -> list[str]:
        """Ordered decode recipe (e.g. ["base64->utf-16le"]) — provenance for the IR report."""
        return [layer.recipe for layer in self.layers]

    @property
    def combined_text(self) -> str:
        """Original plus every decoded layer, joined — the text to re-scan for IoCs/techniques."""
        return "\n".join([self.original, *(layer.text for layer in self.layers)])


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    # U+FFFD (replacement char) must NOT count as printable, or garbage decodes score high.
    ok = sum(1 for c in text if (c.isprintable() or c in "\r\n\t") and c != "�")
    return ok / len(text)


def _bounded_gunzip(raw: bytes, max_output: int) -> str | None:
    """Inflate gzip/zlib, capped at max_output bytes (decompression-bomb guard)."""
    for wbits in (16 + zlib.MAX_WBITS, zlib.MAX_WBITS):  # gzip, then raw zlib
        try:
            out = zlib.decompressobj(wbits).decompress(raw, max_output)
            if out:
                return out.decode("utf-8", "replace")
        except zlib.error:
            continue
    return None


def _normalise_b64(token: str) -> str:
    """Pad or trim a base64 token to a decodable length, else "".

    Log pipelines routinely strip ``=`` padding and SIEMs truncate long fields, so a token
    whose length is not a multiple of four still holds complete, decodable quartets. A
    remainder of 1 can never be a valid tail, so the incomplete final char is dropped; a
    remainder of 2/3 is re-padded. Recovering the prefix surfaces mid-string IoCs that an
    all-or-nothing length check would discard.
    """
    core = token.rstrip("=")
    rem = len(core) % 4
    if rem == 1:
        core = core[:-1]  # a lone trailing char cannot be padded into a valid quartet
    elif rem:
        core += "=" * (4 - rem)
    return core if len(core) >= 4 else ""


def _decode_base64_token(token: str, max_output: int) -> list[tuple[str, str]]:
    """Decode one base64 token every plausible way; return [(recipe, text)] that look like text."""
    try:
        raw = base64.b64decode(token, validate=False)
    except (binascii.Error, ValueError):
        return []
    if not raw:
        return []
    # compressed payload?
    if raw[:2] == b"\x1f\x8b" or raw[:1] == b"\x78":
        gz = _bounded_gunzip(raw, max_output)
        if gz and _printable_ratio(gz) >= _PRINTABLE_MIN:
            return [("base64->gzip", gz[:max_output])]
    even = raw[: len(raw) & ~1]  # UTF-16LE needs even length; tolerate a truncated blob
    # NUL-dense bytes are decisively UTF-16LE-encoded ASCII — the common -EncodedCommand case.
    if raw.count(0) >= len(raw) * 0.25:
        try:
            text = even.decode("utf-16le")
        except (UnicodeDecodeError, LookupError):
            return []
        return [("base64->utf-16le", text[:max_output])] if _printable_ratio(text) >= _PRINTABLE_MIN else []
    # Low NUL density: prefer UTF-8. Genuine UTF-8 base64 always decodes here, so it is never
    # mis-read as UTF-16LE (which would fabricate printable-but-wrong CJK).
    try:
        text = raw.decode("utf-8")
        if _printable_ratio(text) >= _PRINTABLE_MIN:
            return [("base64->utf-8", text[:max_output])]
    except (UnicodeDecodeError, LookupError):
        pass
    # Only now try UTF-16LE — the non-ASCII -EncodedCommand evasion, where the payload is real
    # UTF-16LE but too non-ASCII to be NUL-dense. Require a real ASCII run so random base64 tokens
    # that merely decode to printable CJK are rejected (an IoC worth recovering is ASCII anyway).
    try:
        text = even.decode("utf-16le")
    except (UnicodeDecodeError, LookupError):
        return []
    if _printable_ratio(text) >= _PRINTABLE_MIN and _ASCII_RUN.search(text):
        return [("base64->utf-16le", text[:max_output])]
    return []


def _decode_hex(blob: str, max_output: int) -> list[tuple[str, str]]:
    hexchars = re.sub(r"(?:\\x|0x|\s)", "", blob)
    if len(hexchars) % 2 or len(hexchars) < 16:
        return []
    try:
        raw = bytes.fromhex(hexchars)
    except ValueError:
        return []
    text = raw.decode("utf-8", "replace")
    return [("hex", text[:max_output])] if _printable_ratio(text) >= _PRINTABLE_MIN else []


def _candidates(text: str, max_output: int) -> list[tuple[str, str]]:
    """All (recipe, decoded_text) attempts that succeeded for a single input string."""
    out: list[tuple[str, str]] = []
    tokens: list[str] = []
    for pat in (_PS_ENC, _FROM_B64):
        tokens += pat.findall(text)
    tokens += _BARE_B64.findall(text)
    seen_tok: set[str] = set()
    for tok in tokens:
        norm = _normalise_b64(tok)  # pad/trim so unpadded or truncated tokens still decode
        if not norm or norm in seen_tok:
            continue
        seen_tok.add(norm)
        out += _decode_base64_token(norm, max_output)
    for hexblob in _HEX.findall(text):
        out += _decode_hex(hexblob, max_output)
    return out


# ── long tail: CrowdSentinel's decoders (every decoding operation chepy has, built in) ─────────
# Tried on a text the stdlib core could not decode. ROT, XOR, reversal and many base alphabets
# "succeed" on any text, so a long-tail result counts only when it reveals something new and real:
# a URL, an IPv4 address, a domain or a command keyword the input did not show.
_AUTO_OPERATIONS = (
    "from_url_encoding", "from_html_entity", "unescape_string", "reverse", "rot_13", "rot_47", "from_hex",
    "from_base32", "from_base85", "from_base58", "from_base62", "from_base45", "from_base36", "from_base91",
    "from_base92", "from_base65536", "from_base16", "from_binary", "from_octal", "from_decimal", "from_charcode",
    "from_hexdump", "from_quoted_printable", "from_uuencode", "from_punycode", "from_utf21", "from_fullwidth",
    "from_italics", "from_upside_down", "from_braille", "from_wingdings", "from_nato", "from_bacon",
    "from_twin_hex", "from_morse_code", "from_letter_number_code", "from_zeckendorf", "cetacean_decode",
    "sms_decode_multitap", "rot_8000", "jwt_decode", "from_messagepack", "from_rison", "decode_bruteforce",
    "gzip_decompress", "zlib_decompress", "bzip_decompress", "lzma_decompress", "unzip_all",
)  # fmt: skip
_RAILFENCE_KEYS = range(2, 9)
_LONG_TAIL_MAX_INPUT = 8_192  # characters one long-tail pass works on, the text and its tokens together
_SHORT_ENOUGH = 1_024  # a bare IP or domain is evidence only from a candidate this short: in kilobytes of
# random text (ROT47 of noise) a "name.cf" or a dotted quad turns up by chance
_XOR_MAX_INPUT = 2_048  # bytes a single-byte XOR brute force works on (256 tries each)
_LOOKAHEAD_MAX = 65_536  # bytes the core may unpack a long-tail result into while judging it
_LONG_TAIL_SECONDS = 3.0  # wall-clock bound on one long-tail pass (the hard stop behind the size caps)
_MAX_TEXTS, _MAX_NESTING = 4_096, 32  # texts taken from one decoder result, and how deep it is walked
_TLDS = (
    "com|net|org|info|biz|io|co|me|ru|cn|su|ua|de|uk|fr|nl|br|in|jp|kr|ir|xyz|top|club|online|site|tk|ml|ga|"
    "cf|gq|pw|cc|ws|onion|local|internal|lan|corp|example|test"
)
_URL = re.compile(r"(?:https?|ftp)://[^\s'\"<>]+", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
# at most 8 labels before the TLD: an unbounded "(label.)+" is quadratic on "a.a.a.a..." (16 KB: 13 s)
_DOMAIN = re.compile(rf"\b(?:[a-z0-9][a-z0-9-]{{0,62}}\.){{1,8}}(?:{_TLDS})\b", re.IGNORECASE)
_KEYWORD = re.compile(
    r"\b(?:powershell|pwsh|cmd\.exe|iex|invoke-expression|invoke-webrequest|downloadstring|downloadfile|"
    r"net\.webclient|start-process|frombase64string|certutil|bitsadmin|mshta|rundll32|regsvr32|wscript|cscript|"
    r"curl|wget|/bin/sh|/bin/bash|chmod)\b",
    re.IGNORECASE,
)
# Results from these come in hundreds per input (brute forces) or turn any text into other text,
# so a chance match is likely: they must reveal a URL, an IP or a long command keyword.
_NOISY = ("rot_47_bruteforce", "xor", "railfence_decode", "decode_bruteforce", "sms_decode_multitap",
          "from_upside_down", "rot_8000")  # fmt: skip


def _host(url: str) -> str:
    """A URL's host (lower case), "" when it names none."""
    return re.sub(r"^[a-z]+://([^/:?#]*).*$", r"\1", url.lower())


def _evidence(text: str) -> set[tuple[str, str]]:
    """What `text` shows, item by item: URLs, hosts (an IP, a domain, a URL's host) and keywords."""
    found: set[tuple[str, str]] = set()
    for url in _URL.findall(text):
        found.add(("url", url.lower()))
        host = _host(url)
        if host:
            found.add(("host", host))
    found.update(("host", ip) for ip in _IPV4.findall(text))
    for domain in _DOMAIN.findall(text):
        if max(len(label) for label in domain.split(".")[:-1]) >= 3:  # "evil.example.com", not "x.co"
            found.add(("domain", domain.lower()))
    found.update(("keyword", word.lower()) for word in _KEYWORD.findall(text))
    return found


def _counts(
    new: set[tuple[str, str]], noisy: bool, shown: set[tuple[str, str]] = frozenset(), short: bool = True
) -> bool:
    """Whether new evidence is enough. A URL always (a scheme and host almost never appear by chance).
    A long command keyword always; a short one only from a quiet decoder. A bare IP or domain only
    from a quiet decoder and only where the input showed no host: ROT/XOR/reversal of a plain IP's
    digits gives another IP, a mutation, not a decode."""
    shows_hosts = any(kind in ("host", "domain") for kind, _ in shown)
    for kind, value in new:
        if kind == "url":
            return True
        if kind == "keyword" and (len(value) >= 6 or (not noisy and short)):  # "iex", "curl": chance in kilobytes
            return True
        if kind in ("host", "domain") and not noisy and not shows_hosts and short:
            return True
    return False


def _as_texts(value: Any) -> list[str]:
    """A decoder's result as text(s): bytes as UTF-8, a brute force's dict/list as each candidate.
    Walked without recursion and bounded: a JWT or MessagePack nested 1,000 deep is hostile input."""
    texts: list[str] = []
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack and len(texts) < _MAX_TEXTS:
        item, depth = stack.pop()
        if isinstance(item, (bytes, bytearray)):
            texts.append(bytes(item).decode("utf-8", "replace"))
        elif isinstance(item, str):
            texts.append(item)
        elif depth < _MAX_NESTING and isinstance(item, (dict, list, tuple)):
            children = list(item.values()) if isinstance(item, dict) else list(item)
            stack.extend((child, depth + 1) for child in reversed(children))
    return texts


def _byte_readings(text: str) -> list[bytes]:
    """The bytes a payload may carry under a text form: hex, base64, or the text itself."""
    readings = []
    hexchars = re.sub(r"(?:\\x|0x|\s|:)", "", text)
    if len(hexchars) >= 8 and len(hexchars) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hexchars):
        readings.append(bytes.fromhex(hexchars))
    token = _normalise_b64(re.sub(r"\s", "", text))
    if token and re.fullmatch(r"[A-Za-z0-9+/]+=*", token):
        try:
            readings.append(base64.b64decode(token))
        except (binascii.Error, ValueError):
            pass
    readings.append(text.encode("utf-8", "replace"))
    return [reading[:_XOR_MAX_INPUT] for reading in readings if reading]


# These decode only non-ASCII text (CJK for rot_8000, braille, fullwidth, ...): on ASCII they cannot
# reveal anything, and rot_8000 alone costs ~60 ms a call building its table.
_NEEDS_NON_ASCII = frozenset({"rot_8000", "from_base65536", "from_braille", "from_wingdings", "from_upside_down",
                              "from_fullwidth", "from_italics"})  # fmt: skip


def _attempts(text: str) -> Iterator[tuple[str, str, tuple, dict]]:
    """(recipe, operation, args, kwargs) for every long-tail attempt on `text`."""
    ascii_only = text.isascii()
    for operation in _AUTO_OPERATIONS:
        if ascii_only and operation in _NEEDS_NON_ASCII:
            continue
        yield f"decode:{operation}", operation, (text,), {}
    yield "decode:base85-rfc1924", "", (text,), {}  # Python's b85 (RFC 1924): chepy has only Ascii85
    yield "decode:rot_47_bruteforce", "rot_47_bruteforce", (text,), {}
    for key in _RAILFENCE_KEYS:
        yield f"decode:railfence_decode(key={key})", "railfence_decode", (text,), {"key": key}
    for reading in _byte_readings(text):
        for key in range(1, 256):
            yield f"decode:xor(key=0x{key:02x})", "xor", (reading,), {"key": f"{key:02x}"}


def _run(operation: str, args: tuple, kwargs: dict) -> Any:
    if not operation:
        return base64.b85decode(args[0].strip())
    return decoders.decode(operation, *args, **kwargs)


@dataclass
class LongTailBudget:
    """Seconds of long-tail work left for a run of calls (bulk analysis shares one across its events).
    Only time spent in the long tail is taken from it, not the stdlib core's."""

    seconds: float
    spent: float = 0.0  # a running total: summing a list of every call grew with the square of the calls

    def left(self) -> float:  # no-test-required: exercised by deobfuscate(long_tail_clock=...) in bulk analysis
        return self.seconds - self.spent


def _reveals(decoded: str, before: set[tuple[str, str]], noisy: bool, max_output: int, weak: bool = True) -> bool:
    """New evidence in `decoded`, or (quiet decoders) in what the stdlib core decodes it into. `weak`:
    a bare IP/domain or short keyword may count (only for the whole, short input, not a token of it)."""
    short = weak and len(decoded) <= _SHORT_ENOUGH
    if _counts(_evidence(decoded) - before, noisy, before, short):
        return True
    if noisy:
        return False
    # one cap on everything the look-ahead examines (50 tokens x 64 KiB), smallest first and skipping what
    # no longer fits, so a large decoy token placed first cannot hide a small URL token after it
    looked = 0
    for text in sorted((text for _, text in _candidates(decoded, min(max_output, _LOOKAHEAD_MAX))), key=len):
        text = text[: _LOOKAHEAD_MAX - looked]  # what still fits is examined, not skipped
        if not text:
            break
        looked += len(text)
        if _counts(_evidence(text) - before, False, before, weak and len(text) <= _SHORT_ENOUGH):
            return True
    return False


_PAYLOAD_TOKENS = (
    re.compile(r"'([^']{8,})'"),  # a quoted string
    re.compile(r'"([^"]{8,})"'),
    re.compile(r"\d{2,3}(?:\s*[,;:]\s*\d{2,3}){7,}"),  # a list of char codes
    re.compile(r"[^\s'\"(),;]{8,}"),  # a long bare token
    re.compile(r"\S{8,}"),  # a whole non-space run (base85/91 alphabets use ( ; and quotes)
)
_MAX_TOKENS = 12


def _payload_tokens(text: str) -> list[str]:
    """The parts of a command line a payload may sit in, longest first: quoted strings, char-code
    lists and long bare tokens (`bash -c <base32>`: the decoder needs the base32, not the line)."""
    tokens = {match for pattern in _PAYLOAD_TOKENS for match in pattern.findall(text)} - {text}
    return sorted(tokens, key=len, reverse=True)[:_MAX_TOKENS]


def _long_tail(
    text: str, max_output: int, budget: int = _LONG_TAIL_MAX_INPUT, clock: LongTailBudget | None = None
) -> list[tuple[str, str]]:
    """Long-tail decodes of `text`, or of a payload token in it, that reveal new evidence."""
    # the text and its payload tokens share one budget of characters: the time is linear in it
    if len(text) > budget:
        return []
    seconds = _LONG_TAIL_SECONDS if clock is None else min(_LONG_TAIL_SECONDS, clock.left())
    started = time.monotonic()
    if seconds <= 0:
        return []
    try:
        return _long_tail_tokens(text, max_output, budget, started + seconds)
    finally:
        if clock is not None:
            clock.spent += time.monotonic() - started


def _long_tail_tokens(text: str, max_output: int, budget: int, until: float) -> list[tuple[str, str]]:
    before = _evidence(text)
    url_shown = any(kind == "url" for kind, _ in before)
    for candidate in (text, *_payload_tokens(text)):
        if url_shown and _URL.search(candidate):
            continue  # a token that shows a URL only mutates into fake ones; the line's other tokens may hide one
        if len(candidate) > budget:
            continue
        budget -= len(candidate)
        # a token pulled out of a line is short by construction, and a line of noise has many: from a token,
        # only a URL or a long keyword counts
        found = _long_tail_of(candidate, before, max_output, weak=candidate is text, until=until)
        if found or time.monotonic() > until:
            return found
    return []


def _long_tail_of(
    text: str, before: set[tuple[str, str]], max_output: int, weak: bool = True, until: float = float("inf")
) -> list[tuple[str, str]]:
    """Long-tail decodes of one string that reveal evidence the whole input (`before`) did not show."""
    url_shown = any(kind == "url" for kind, _ in before)
    if url_shown and weak:
        return []  # the whole line shows a URL: transforming it only invents indicators (tokens are still tried)
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for recipe, operation, args, kwargs in _attempts(text):
        if time.monotonic() > until:
            return found
        if url_shown and operation in _NOISY:
            continue  # beside a shown URL only quiet decoders: brute forces would add chance matches
        try:
            result = _run(operation, args, kwargs)
        except Exception:  # noqa: S112 - an input the decoder does not take is no decode
            continue
        noisy = operation in _NOISY
        if noisy and found:
            return found  # a quiet decoder already revealed it: brute forces only add chance matches
        for decoded in _as_texts(result):
            if len(decoded) < 4 or decoded in seen or decoded == text:
                continue
            seen.add(decoded)
            if _printable_ratio(decoded) >= _PRINTABLE_MIN and _reveals(decoded, before, noisy, max_output, weak):
                found.append((recipe, decoded[:max_output]))
                if len(found) >= 4:  # enough: the best few, not every rotation of one payload
                    return found
    return found


# ── explicit recipe: named decoding operations in order (keyed ciphers, multi-byte XOR, ...) ──────
MAX_RECIPE_STEPS = 16
_SCALAR = (str, int, float, bool, type(None))


def _recipe_value(value: Any) -> bool:
    """A recipe argument: a plain value, or a dict/list of plain values (Huffman codes)."""
    if isinstance(value, _SCALAR):
        return True
    if isinstance(value, list):
        return all(isinstance(item, _SCALAR) for item in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and isinstance(v, _SCALAR) for k, v in value.items())
    return False


def _recipe_step(step: Any) -> tuple[str, list, dict]:
    if isinstance(step, str):
        operation, args, kwargs = step, [], {}
    elif isinstance(step, dict) and isinstance(step.get("op"), str) and set(step) <= {"op", "args", "kwargs"}:
        operation, args, kwargs = step["op"], step.get("args") or [], step.get("kwargs") or {}
    else:
        raise ValueError(f"a recipe step is an operation name or {{'op', 'args', 'kwargs'}}, not {step!r}"[:200])
    if operation not in decoders.OPERATIONS:
        raise ValueError(f"unknown decoding operation: {operation}"[:200])
    if not isinstance(args, list) or not isinstance(kwargs, dict) or not all(isinstance(k, str) for k in kwargs):
        raise ValueError(f"{operation}: args is a list and kwargs a dict of named values")
    if not all(_recipe_value(value) for value in [*args, *kwargs.values()]):
        raise ValueError(f"{operation}: arguments are plain values (text, numbers, true/false) or a dict of them")
    return operation, args, kwargs


def _step_label(operation: str, args: list, kwargs: dict) -> str:
    shown = [repr(arg) for arg in args] + [f"{key}={value!r}" for key, value in kwargs.items()]
    return f"recipe:{operation}({', '.join(shown)})"[:160]


def apply_recipe(text: str, recipe: Any, max_output: int = 1_000_000) -> list[DeobLayer]:
    """Apply named decoding operations to `text` in order, each on the previous one's result (as chepy
    chains them): the way to decode what no automatic pass can guess, such as a Vigenère key or a
    multi-byte XOR. One layer per step. A bad recipe or a step that cannot decode is a ValueError
    that names the step."""
    if not isinstance(recipe, list) or not recipe:
        raise ValueError('a recipe is a list of steps, e.g. [{"op": "vigenere_decode", "kwargs": {"key": "k"}}]')
    if len(recipe) > MAX_RECIPE_STEPS:
        raise ValueError(f"a recipe has at most {MAX_RECIPE_STEPS} steps")
    steps = [_recipe_step(step) for step in recipe]  # all checked before any runs
    layers: list[DeobLayer] = []
    current: Any = text
    for number, (operation, args, kwargs) in enumerate(steps, 1):
        try:
            current = decoders.decode(operation, current, *args, **kwargs)
        except Exception as exc:
            raise ValueError(
                f"step {number} ({operation}) could not decode: {type(exc).__name__}: {exc}"[:300]
            ) from None
        layers.append(DeobLayer(_step_label(operation, args, kwargs), "\n".join(_as_texts(current))[:max_output]))
    return layers


def deobfuscate(
    text: str,
    *,
    max_depth: int = 4,
    max_output: int = 1_000_000,
    max_layers: int = 64,
    long_tail: bool = True,
    long_tail_budget: int = _LONG_TAIL_MAX_INPUT,
    long_tail_clock: LongTailBudget | None = None,
) -> DeobResult:
    """Peel encoding layers off ``text`` and return the decoded layers + recipe.

    DIY (stdlib) core handles base64 (→UTF-16LE/UTF-8/gzip), ``FromBase64String``, bare base64
    and hex, recursively up to ``max_depth``. Where the core decodes nothing and ``long_tail`` is
    set, CrowdSentinel's decoders (every chepy decoding operation, src/clients/common/decoders)
    are tried, kept only when they reveal new evidence; their output is decoded further.
    Bounded by depth, layer count, total bytes and the long tail's input caps.
    """
    if not text:
        return DeobResult(text or "", ())
    layers: list[DeobLayer] = []
    seen: set[str] = {text}
    total = 0
    frontier: list[tuple[str, int]] = [(text, 0)]
    while frontier and len(layers) < max_layers:
        cur, depth = frontier.pop(0)
        if depth >= max_depth:
            continue
        candidates = _candidates(cur, max_output)
        if not candidates and long_tail:
            candidates = _long_tail(cur, max_output, long_tail_budget, long_tail_clock)
        for recipe, decoded in candidates:
            if not decoded or decoded in seen:
                continue
            seen.add(decoded)
            layers.append(DeobLayer(recipe, decoded))
            total += len(decoded)
            if total >= max_output or len(layers) >= max_layers:
                frontier = []
                break
            frontier.append((decoded, depth + 1))

    return DeobResult(text, tuple(layers))
