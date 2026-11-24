"""nmap XML (`-oX -`), parsed on the controller. Banners and service names come from
the network, so they are untrusted text: only known element shapes are read, the one DTD nmap
writes (`<!DOCTYPE nmaprun>`) is allowed and any other refused, sizes are capped, and free text
stays in `title` (stored as untrusted)."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET  # the only DTD allowed is nmap's own, without entities
from typing import Any

LAYER = "network"
MAX_XML_BYTES = 32 << 20
_NMAP_DTD = b"<!DOCTYPE nmaprun>"
_DTD = re.compile(rb"<!(DOCTYPE|ENTITY)", re.IGNORECASE)
_SERVICE = re.compile(r"[a-z0-9][a-z0-9._/+-]{0,63}")
# services that carry credentials or sessions in clear text (severity when found open)
CLEARTEXT = {"telnet": "high", "rlogin": "high", "rsh": "high", "rexec": "high", "login": "high", "shell": "high",
             "exec": "high", "ftp": "medium", "tftp": "medium", "vnc": "medium", "pop3": "low", "imap": "low"}  # fmt: skip


MAX_REGISTRY_BYTES = 8 << 20
_UNNAMED = {"tcpwrapped", "unknown"}  # the version scan could not name the service: nmap's port registry does
_REGISTRY_LINE = re.compile(r"([a-z0-9][a-z0-9._/+-]{0,63})\t([0-9]{1,5})/(tcp|udp)\b")


class NetworkScanError(ValueError):
    """The scanner's output cannot be used."""


def registry(text: str) -> dict[tuple[str, int], str]:
    """nmap's own port registry (nmap-services: `name<TAB>port/proto<TAB>frequency`), by (proto, port)."""
    found: dict[tuple[str, int], str] = {}
    for line in text[:MAX_REGISTRY_BYTES].splitlines():
        match = _REGISTRY_LINE.match(line)
        if match and match[1] != "unknown":
            found.setdefault((match[3], int(match[2])), match[1])
    return found


def _text(value: str | None, limit: int = 120) -> str:
    return " ".join(str(value or "").split())[:limit]


def parse(xml: bytes, ports_named: dict[tuple[str, int], str] | None = None) -> dict[str, dict[str, Any]]:
    """{address: {"up": bool, "timedout": bool, "ports": [{proto, port, service, product, version,
    registered}]}}: a host nmap's host timeout ended was not fully scanned.
    `ports_named`: nmap's port registry, for a port whose service the version scan could not name
    (tcpwrapped: TCP wrappers cut the probe short; the service behind still runs)."""
    if len(xml) > MAX_XML_BYTES:
        raise NetworkScanError("nmap output too large")
    body = xml.replace(_NMAP_DTD, b"", 1)
    if _DTD.search(body):
        raise NetworkScanError("unexpected DTD in nmap output: refused")
    try:
        root = ET.fromstring(body)  # noqa: S314 - size capped, no DTD left
    except ET.ParseError as exc:
        raise NetworkScanError(f"nmap output is not XML ({exc})") from exc
    if root.tag != "nmaprun":
        raise NetworkScanError("not nmap XML output")
    hosts: dict[str, dict[str, Any]] = {}
    for host in root.iter("host"):
        address = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in {"ipv4", "ipv6"}), None)
        try:
            address = str(ipaddress.ip_address(address or ""))
        except ValueError:
            continue
        status = host.find("status")
        ports: list[dict[str, Any]] = []
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            name = (service.get("name") if service is not None else "") or "unknown"
            proto, number = "udp" if port.get("protocol") == "udp" else "tcp", int(port.get("portid") or 0)
            seen = name if _SERVICE.fullmatch(name) else "unknown"
            # only what nmap itself could not name: a name posture refuses (X11, H.323/Q.931) answered
            named = (ports_named or {}).get((proto, number)) if name in _UNNAMED else None
            ports.append({
                "proto": proto,
                "port": number,
                "service": named or seen,
                "registered": bool(named),
                **({"seen": seen} if named else {}),
                "product": _text(service.get("product") if service is not None else ""),
                "version": _text(service.get("version") if service is not None else "", 60),
            })  # fmt: skip
        hosts[address] = {"up": status is not None and status.get("state") == "up",
                          "ports": [p for p in ports if 0 < p["port"] < 65536],
                          "timedout": host.get("timedout") == "true"}  # nmap's host timeout ended it: partial  # fmt: skip
    return hosts


def findings(host_id: str, ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One info finding per open port, and one more for each clear-text service: at its severity when
    the version scan named it, low (`network.cleartext_possible`) when only nmap's port registry did.
    A port cut short by TCP wrappers looks the same to nmap as a service closing on a sender it does
    not allow (rsyslog's AllowedSender) or a firewall that completes every handshake: a guess."""
    found = []
    for p in sorted(ports, key=lambda p: (p["proto"], p["port"])):
        seen = f"{p.get('seen')} (nmap registers the port for {p['service']})" if p.get("registered") else p["service"]
        what = " ".join(x for x in (seen, p["product"], p["version"]) if x)
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "medium",
            "rule": {"id": f"network.open.{p['proto']}.{p['port']}", "name": f"Open {p['proto']}/{p['port']}",
                     "ruleset": "nmap", "severity": "info"},
            "title": f"{p['proto']}/{p['port']} open: {what}"[:300],
        })  # fmt: skip
        if p["service"] in CLEARTEXT and p.get("registered"):
            found.append({
                "host_id": host_id, "layer": LAYER, "confidence": "low",
                "rule": {"id": f"network.cleartext_possible.{p['service']}.{p['port']}",
                         "name": f"Possibly clear-text {p['service']} service", "ruleset": "posture", "severity": "low"},
                "title": (f"{p['proto']}/{p['port']} accepts and closes at once (nmap: {p.get('seen')}), on the port "
                          f"nmap registers for {p['service']}: TCP wrappers in front of {p['service']} do this, so do a "
                          "service refusing this sender and a firewall that completes every handshake")[:300],
            })  # fmt: skip
        elif p["service"] in CLEARTEXT:
            found.append({
                "host_id": host_id, "layer": LAYER, "confidence": "medium",
                "rule": {"id": f"network.cleartext.{p['service']}.{p['port']}",
                         "name": f"Clear-text {p['service']} service", "ruleset": "posture",
                         "severity": CLEARTEXT[p["service"]]},
                "title": f"{p['service']} on {p['proto']}/{p['port']}: credentials and sessions cross the network unencrypted",
            })  # fmt: skip
    return found
