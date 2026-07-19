"""Deobfuscate encoded command lines so hidden IoCs become recoverable.

Real intrusions hide their C2/URLs inside encodings the SIEM stores verbatim — most commonly a
PowerShell ``-EncodedCommand`` (base64 of UTF-16LE), but also ``FromBase64String``, base64->gzip,
bare base64 pipes, and hex. Plaintext hunting and IoC extraction never see the inner indicators
(a live investigation missed a C2 ``10.50.1.99`` for exactly this reason).

This module peels those layers with the **Python standard library only** (``base64``/``zlib``/
``codecs``/``binascii``) — no Node, no CyberChef, no third-party dependency. base64/hex form the
core; a base32/45/36 pass covers the long tail. Decode-only: nothing here executes or evaluates
decoded content, and output is bounded (depth + bytes) so a decompression bomb can't hang or
exhaust memory.

Design: docs/superpowers/plans/2026-07-19-deobfuscate-encoded-iocs-plan.md
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass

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


# ── long-tail base decoders (stdlib only; no third-party dependency) ─────────
# base32/base45/base36 cover encodings the base64/hex core doesn't. They run ONLY as a fallback
# (when nothing else decoded) and each self-gates: non-matching input raises and is skipped, so
# false positives stay low. XOR/ROT are deliberately excluded — they "succeed" on any input and
# would fabricate layers. (Previously delegated to the optional `chepy` package; that dragged in
# `pgpy`, which is unimportable on Python 3.13 and poisoned sys.modules — so these are now DIY.)
_B45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_B45_MAP = {c: i for i, c in enumerate(_B45_ALPHABET)}


def _decode_base32(token: str) -> bytes:
    """RFC 4648 base32 (stdlib). Strip whitespace, uppercase, re-pad so wrapped/unpadded decode."""
    up = re.sub(r"\s+", "", token).upper()
    return base64.b32decode(up + "=" * ((-len(up)) % 8))


def _decode_base45(token: str) -> bytes:
    """RFC 9285 base45. 3 chars -> 2 bytes, a trailing 2 chars -> 1 byte."""
    if len(token) % 3 == 1:
        raise ValueError("invalid base45 length")
    out = bytearray()
    for i in range(0, len(token), 3):
        chunk = token[i : i + 3]
        n = sum(_B45_MAP[c] * (45**j) for j, c in enumerate(chunk))
        if len(chunk) == 3:
            if n > 0xFFFF:
                raise ValueError("base45 group out of range")
            out += n.to_bytes(2, "big")
        else:
            if n > 0xFF:
                raise ValueError("base45 group out of range")
            out += n.to_bytes(1, "big")
    return bytes(out)


def _decode_base36(token: str) -> bytes:
    """base36 integer -> bytes. int() self-gates on any non-[0-9A-Za-z] input."""
    n = int(re.sub(r"\s+", "", token), 36)
    return n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""


_LONG_TAIL = (("base32", _decode_base32), ("base45", _decode_base45), ("base36", _decode_base36))


def _long_tail_bases(text: str, max_output: int) -> list[tuple[str, str]]:
    """Best-effort base32/45/36 decode of the whole token, stdlib only.

    Passes the raw text to each decoder (no global strip — base45 uses space as a data symbol);
    base32/base36 strip their own whitespace since it is invalid in those alphabets.
    """
    if len(text.strip()) < 8:
        return []
    for name, fn in _LONG_TAIL:
        try:
            raw = fn(text)
        except (ValueError, binascii.Error, KeyError, OverflowError):
            continue  # self-gate: a char/length outside this base's alphabet just skips it
        if not raw:
            continue
        decoded = raw.decode("utf-8", "replace")
        # accept only a printable result with a real ASCII run that actually changed the text
        # (rejects the garbage-but-printable decode a permissive base alphabet can produce)
        if decoded != text and _printable_ratio(decoded) >= _PRINTABLE_MIN and _ASCII_RUN.search(decoded):
            return [(name, decoded[:max_output])]
    return []


def deobfuscate(
    text: str,
    *,
    max_depth: int = 4,
    max_output: int = 1_000_000,
    max_layers: int = 64,
    use_long_tail: bool = True,
) -> DeobResult:
    """Peel encoding layers off ``text`` and return the decoded layers + recipe.

    Stdlib-only core handles base64 (→UTF-16LE/UTF-8/gzip), ``FromBase64String``, bare base64
    and hex, recursively up to ``max_depth``. When nothing decodes and ``use_long_tail`` is set,
    a base32/45/36 pass covers the long tail. Bounded by depth, layer count and total bytes.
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
        for recipe, decoded in _candidates(cur, max_output):
            if not decoded or decoded in seen:
                continue
            seen.add(decoded)
            layers.append(DeobLayer(recipe, decoded))
            total += len(decoded)
            if total >= max_output or len(layers) >= max_layers:
                frontier = []
                break
            frontier.append((decoded, depth + 1))

    if not layers and use_long_tail:
        layers += [DeobLayer(r, t) for r, t in _long_tail_bases(text, max_output)]

    return DeobResult(text, tuple(layers))
