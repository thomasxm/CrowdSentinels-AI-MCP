"""Pyramid of Pain and Diamond Model sections built from an investigation report's own evidence.

generate_investigation_report adds both, so every report carries them whether or not the model
driving the investigation called the framework guide tools. Pure functions over the report's
IoCs ({type, value}), ATT&CK techniques, hosts and users: no lookups, nothing invented. The
values come from logs an attacker can write, so nothing here may raise on a value's content.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from src.storage.models import IoCType
from src.storage.smart_extractor import PYRAMID_PRIORITY

# David Bianco's Pyramid of Pain, bottom (trivial for an adversary to change) to top (tough).
PYRAMID_LEVELS = {
    1: ("Hash values", "Trivial"),
    2: ("IP addresses", "Easy"),
    3: ("Domain names", "Simple"),
    4: ("Network/host artifacts", "Annoying"),
    5: ("Tools", "Challenging"),
    6: ("TTPs", "Tough"),
}
MAX_EXAMPLES = 3
MAX_VALUES = 10
_VALUE_CHARS = 120

# The case's own hosts and accounts are the Diamond Model's target, not adversary indicators.
_TARGET_TYPES = {"hostname", "user"}
_CAPABILITY_TYPES = {"process", "commandline", "file_path", "hash", "service", "scheduled_task", "registry_key"}
_INFRASTRUCTURE_TYPES = {"ip", "domain", "url", "email"}
_UNTYPED = {"", "unknown", "other", "none"}

_URL_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_WINDOWS_PATH_RE = re.compile(r"^(?:[a-z]:\\|\\\\[^\\])", re.IGNORECASE)
# declared types other tools emit, mapped onto the store's IoCType names
_TYPE_ALIASES = {
    "process_name": "process", "image": "process", "tool": "process",
    "file_hash": "hash", "md5": "hash", "sha1": "hash", "sha256": "hash",
    "c2_domain": "domain", "fqdn": "domain", "c2_ip": "ip", "ip_address": "ip", "src_ip": "ip", "dst_ip": "ip",
    "command_line": "commandline", "cmdline": "commandline", "registry": "registry_key", "file": "file_path",
    "filename": "file_path", "file_name": "file_path", "path": "file_path", "username": "user", "account": "user",
    "host": "hostname", "computer_name": "hostname", "task": "scheduled_task",
}  # fmt: skip
_INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".home.arpa", ".localdomain", ".intranet")


def _level(ioc_type: str) -> int | None:
    """Pyramid level for a type the store knows; None for one it cannot place."""
    try:
        return PYRAMID_PRIORITY.get(IoCType(ioc_type))
    except ValueError:
        return None


def _ioc_type(ioc: dict) -> str:
    """The IoC's store type.

    A declared type the store does not know is mapped through _TYPE_ALIASES. An untyped value
    is placed only when its shape is unambiguous: an IP, a URL with a scheme, a Windows path.
    Anything else is "unknown": guessing domains or hashes from shape mislabels file names,
    machine ids and web paths as adversary indicators.
    """
    declared = str(ioc.get("type") or "").strip().lower()
    declared = _TYPE_ALIASES.get(declared, declared)
    if declared not in _UNTYPED and _level(declared) is not None:
        return declared
    value = str(ioc.get("value", "")).strip()
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if _URL_RE.match(value):
        return "url"
    if _WINDOWS_PATH_RE.match(value):
        return "file_path"
    return "unknown"


def _short(value: Any) -> str:
    text = str(value)
    return text if len(text) <= _VALUE_CHARS else text[: _VALUE_CHARS - 1] + "…"


def _technique_label(technique: dict) -> str:
    tid = str(technique.get("technique_id") or "")
    name = str(technique.get("technique_name") or technique.get("name") or "")
    return _short(f"{tid} {name}".strip() if name and name != tid else tid)


def _unique(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _typed(iocs: list[dict]) -> list[tuple[str, str]]:
    return [(_ioc_type(i), _short(i["value"])) for i in iocs if isinstance(i, dict) and i.get("value")]


def pyramid_of_pain(iocs: list[dict], techniques: list[dict]) -> dict[str, Any]:
    """Rank the adversary's indicators by how much it would cost them to change, highest first."""
    buckets: dict[int, list[str]] = {level: [] for level in PYRAMID_LEVELS}
    unclassified: list[str] = []
    for technique in techniques:
        if isinstance(technique, dict) and technique.get("technique_id"):
            buckets[6].append(_technique_label(technique))
    for ioc_type, value in _typed(iocs):
        if ioc_type in _TARGET_TYPES:
            continue
        level = _level(ioc_type)
        (buckets[level] if level else unclassified).append(value)
    ranking = []
    for level in sorted(buckets, reverse=True):
        values = _unique(buckets[level])
        if values:
            name, difficulty = PYRAMID_LEVELS[level]
            ranking.append({"level": level, "name": name, "difficulty": difficulty, "count": len(values),
                            "examples": values[:MAX_EXAMPLES]})  # fmt: skip
    out: dict[str, Any] = {
        "ranking": ranking,
        "note": "Detections built on the top levels (TTPs, tools) cost the adversary most to evade; hashes and "
        "IPs at the bottom are the cheapest for them to change. Counts are of the report's IoC list, which is "
        "capped per type (see ioc_caps); the case's own hosts and users are the Diamond Model's target.",
    }
    unclassified = _unique(unclassified)
    if unclassified:
        out["unclassified"] = {"count": len(unclassified), "examples": unclassified[:MAX_EXAMPLES]}
    return out


def _host_of(value: str) -> str:
    """The host of an IP, domain, URL, host:port, mail address or scheme-less URL; "" when it
    cannot be read. Never raises."""
    try:
        if _URL_RE.match(value):
            return (urlsplit(value).hostname or "").lower()
    except ValueError:  # e.g. "http://[evil.example/x": urlsplit rejects malformed hosts
        return ""
    host = value.rsplit("@", 1)[-1].split("/", 1)[0].strip().lower()
    if host.startswith("["):
        return host[1 : host.index("]")] if "]" in host else ""
    if host.count(":") == 1:  # host:port (an IPv6 address has several colons)
        host = host.split(":", 1)[0]
    return host.rstrip(".")


def _is_public(value: str) -> bool | None:
    """True for a public address or name; False for a non-public one (private, loopback,
    link-local, multicast, documentation ranges, single-label or internal-suffix names); None
    when the value cannot be read as either."""
    host = _host_of(value)
    if not host:
        return None
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return "." in host and not host.endswith(_INTERNAL_SUFFIXES)
    # Python counts multicast (224.0.0.0/4, ff00::/8) as global; it is never adversary infrastructure
    return address.is_global and not (address.is_multicast or address.is_reserved or address.is_unspecified)


def _vertex(values: list[str]) -> dict[str, Any]:
    unique = _unique(values)
    return {"total": len(unique), "values": unique[:MAX_VALUES]}


def diamond_model(iocs: list[dict], techniques: list[dict], hosts: list[str], users: list[str]) -> dict[str, Any]:
    """Fill the four Diamond Model vertices from the evidence; an empty vertex is listed in `gaps`.

    Each list carries its `total` and up to MAX_VALUES `values`; hosts and users are sorted so
    the same case always gives the same report. Evidence that fits no vertex is `unplaced`.
    """
    typed = _typed(iocs)
    network = [v for t, v in typed if t in _INFRASTRUCTURE_TYPES]
    readable = [(v, _is_public(v)) for v in network]
    capability = {
        "techniques": _vertex([_technique_label(t) for t in techniques if isinstance(t, dict)]),
        "tools_and_artifacts": _vertex([v for t, v in typed if t in _CAPABILITY_TYPES]),
    }
    infrastructure = {
        "public": _vertex([v for v, public in readable if public]),
        "non_public": _vertex([v for v, public in readable if public is False]),
        "unreadable": _vertex([v for v, public in readable if public is None]),
    }
    target = {
        "hosts": _vertex(sorted({_short(h) for h in hosts if h})),
        "users": _vertex(sorted({_short(u) for u in users if u})),
    }
    gaps = ["adversary"] + [
        name
        for name, part in (("capability", capability), ("infrastructure", infrastructure), ("target", target))
        if not any(v["total"] for v in part.values())
    ]
    out: dict[str, Any] = {
        "adversary": "Not attributed: the evidence names no actor. Attribute only from intelligence that does.",
        "capability": capability,
        "infrastructure": infrastructure,
        "target": target,
        "gaps": gaps,
    }
    placed = _CAPABILITY_TYPES | _INFRASTRUCTURE_TYPES | _TARGET_TYPES
    unplaced = [v for t, v in typed if t not in placed]
    if unplaced:
        out["unplaced"] = _vertex(unplaced)
    return out
