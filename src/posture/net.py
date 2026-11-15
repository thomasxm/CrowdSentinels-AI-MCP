"""Address, hostname and distinguished-name helpers shared by inventory, config and the guard.

- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is canonicalised to the IPv4 address it maps, so it cannot
  slip past IPv4 rules.
- Forms that embed IPv4 in ways the guard cannot evaluate safely (6to4, Teredo, NAT64) or carry a
  zone index are reported by `ambiguity`, and the guard refuses them.
- DNs are parsed per RFC 4514 (escaped `,` `+` and hex escapes), so `CN=a\\,OU=X` is not "under"
  `OU=X`.
"""

from __future__ import annotations

import ipaddress
import re
import string

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
RDN = frozenset[tuple[str, str]]

NAT64_PREFIXES = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
_HOSTNAME = re.compile(r"(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9_-]{1,63}(?<!-))*")


def parse_ip(text: object) -> IPAddress | None:
    try:
        address = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None and not address.scope_id:
        return address.ipv4_mapped
    return address


def canonical_ip(text: object) -> str | None:
    address = parse_ip(text)
    return None if address is None else str(address)


def canonical_name(text: object) -> str | None:
    name = str(text).strip().rstrip(".").lower()
    return name if _HOSTNAME.fullmatch(name) else None


def ambiguity(address: IPAddress) -> str | None:
    """Why the guard cannot evaluate this address safely, or None if it can."""
    if not isinstance(address, ipaddress.IPv6Address):
        return None
    if address.scope_id:
        return "zone_index"
    if address.sixtofour is not None:
        return "6to4"
    if address.teredo is not None:
        return "teredo"
    if any(address in prefix for prefix in NAT64_PREFIXES):
        return "nat64"
    return None


def _split_unescaped(text: str, separator: str) -> list[str]:
    parts, current, index = [], [], 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            if index + 1 >= len(text):
                raise ValueError("dangling escape")
            current.append(text[index : index + 2])
            index += 2
            continue
        if char == separator:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        index += 1
    parts.append("".join(current))
    return parts


def _unescape(value: str) -> str:
    out, index = bytearray(), 0
    while index < len(value):
        char = value[index]
        pair = value[index + 1 : index + 3]
        if char == "\\" and len(pair) == 2 and all(c in string.hexdigits for c in pair):
            out += bytes.fromhex(pair)
            index += 3
        elif char == "\\":
            out += value[index + 1].encode()
            index += 2
        else:
            out += char.encode()
            index += 1
    return out.decode("utf-8")


def _strip_value(raw: str) -> str:
    stripped = raw.lstrip(" ").rstrip(" ")
    trailing_backslashes = len(stripped) - len(stripped.rstrip("\\"))
    return stripped + " " if trailing_backslashes % 2 else stripped  # keep an escaped trailing space


def parse_dn(text: str) -> tuple[RDN, ...]:
    """RFC 4514 DN -> RDNs, each a set of (lower-case type, lower-case value). Raises ValueError."""
    if not str(text).strip():
        raise ValueError("empty DN")
    rdns = []
    for rdn_text in _split_unescaped(str(text).strip(), ","):
        pairs = []
        for ava in _split_unescaped(rdn_text, "+"):
            kind, separator, value = ava.partition("=")
            if not separator or not kind.strip() or not value.strip():
                raise ValueError(f"invalid RDN {rdn_text.strip()!r}")
            pairs.append((kind.strip().lower(), _unescape(_strip_value(value)).lower()))
        rdns.append(frozenset(pairs))
    return tuple(rdns)


def dn_under(child: tuple[RDN, ...], parent: tuple[RDN, ...]) -> bool:
    """True when `child` is `parent` or inside it (RDN sequences, compared from the root)."""
    return len(child) >= len(parent) and child[len(child) - len(parent) :] == parent
