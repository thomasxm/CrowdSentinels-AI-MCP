"""Deobfuscate encoded command lines so hidden IoCs become recoverable.

Real intrusions hide their C2/URLs inside encodings the SIEM stores verbatim — most commonly a
PowerShell ``-EncodedCommand`` (base64 of UTF-16LE), but also ``FromBase64String``, base64->gzip,
bare base64 pipes, and hex. Plaintext hunting and IoC extraction never see the inner indicators
(a live investigation missed a C2 ``10.50.1.99`` for exactly this reason).

This module peels those layers with the **Python standard library only** (``base64``/``zlib``/
``codecs``/``binascii``) — no Node, no CyberChef. ``chepy`` (pure-Python, pip-installable) is an
**optional** soft dependency used only for the long tail (XOR/exotic encodings); its absence
degrades gracefully. Decode-only: nothing here executes or evaluates decoded content, and output
is bounded (depth + bytes) so a decompression bomb can't hang or exhaust memory.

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
    # Pick the text codec by null-byte density, not guesswork: UTF-16LE-encoded ASCII (the
    # PowerShell -EncodedCommand default) is ~50% 0x00; UTF-8 text has none. This avoids
    # mis-decoding genuine UTF-8 base64 as UTF-16LE (which would yield printable-but-wrong CJK).
    if raw.count(0) >= len(raw) * 0.25:
        even = raw[: len(raw) & ~1]  # UTF-16LE needs even length; tolerate a truncated blob
        try:
            text, name = even.decode("utf-16le"), "base64->utf-16le"
        except (UnicodeDecodeError, LookupError):
            return []
    else:
        try:
            text, name = raw.decode("utf-8"), "base64->utf-8"
        except (UnicodeDecodeError, LookupError):
            return []
    return [(name, text[:max_output])] if _printable_ratio(text) >= _PRINTABLE_MIN else []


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
        if tok in seen_tok or len(tok) % 4:  # base64 length must be a multiple of 4
            continue
        seen_tok.add(tok)
        out += _decode_base64_token(tok, max_output)
    for hexblob in _HEX.findall(text):
        out += _decode_hex(hexblob, max_output)
    return out


def _load_chepy():  # pragma: no cover - exercised only when chepy is installed
    """Return the chepy module if the optional dependency is installed, else None."""
    try:
        import chepy  # type: ignore

        return chepy
    except Exception:
        return None


# Long-tail base decoders the stdlib core doesn't implement. chepy has NO auto-"magic" in its
# library API, so we try a curated set; each base alphabet self-gates (non-matching input
# raises), which keeps false positives low. XOR/ROT are deliberately excluded from the AUTO
# path — they always "succeed" on any text and would fabricate layers.
_CHEPY_OPS = (("chepy:base32", "from_base32"), ("chepy:base45", "from_base45"), ("chepy:base36", "from_base36"))


def _chepy_magic(text: str, max_output: int) -> list[tuple[str, str]]:  # pragma: no cover
    """Best-effort long-tail decode via chepy's base decoders, if chepy is installed."""
    chepy = _load_chepy()
    if chepy is None:
        return []
    for name, method in _CHEPY_OPS:
        try:
            val = getattr(chepy.Chepy(text), method)().o
        except Exception:
            continue
        decoded = val.decode("utf-8", "replace") if isinstance(val, bytes) else str(val)
        # accept only a printable result that actually changed the text (self-gated bases make
        # garbage input error out; this rejects the rare printable-but-noise decode)
        if decoded and decoded != text and _printable_ratio(decoded) >= _PRINTABLE_MIN:
            return [(name, decoded[:max_output])]
    return []


def deobfuscate(
    text: str,
    *,
    max_depth: int = 4,
    max_output: int = 1_000_000,
    max_layers: int = 64,
    use_chepy: bool = True,
) -> DeobResult:
    """Peel encoding layers off ``text`` and return the decoded layers + recipe.

    DIY (stdlib) core handles base64 (→UTF-16LE/UTF-8/gzip), ``FromBase64String``, bare base64
    and hex, recursively up to ``max_depth``. When nothing decodes and ``use_chepy`` is set, an
    optional ``chepy`` pass covers the long tail. Bounded by depth, layer count and total bytes.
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

    if not layers and use_chepy:
        layers += [DeobLayer(r, t) for r, t in _chepy_magic(text, max_output)]

    return DeobResult(text, tuple(layers))
