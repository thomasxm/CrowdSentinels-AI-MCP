"""pfSense configuration, judged on the controller from the facts the host's own PHP reads out of
/cf/conf/config.xml (collect_pfsense_config.yml, files/pfsense_facts.php): no secret leaves the
host. What the configuration itself says, never a guess:

- `access.default_password` (critical for an administrator, else high): an enabled account still
  accepts pfSense's documented factory password (checked on the host with its own crypt);
- `network.wan_any_rule` (high): an enabled inbound WAN rule passes any source to any destination,
  on every protocol or every TCP/UDP port;
- `network.wan_management` (high): an enabled inbound WAN rule lets any source reach the firewall
  itself (`(self)`, the WAN address) over TCP on the web interface's or SSH's port, or on every
  port; or pfSense has one interface and its anti-lockout rule opens those ports on WAN to any
  source (filter.inc does so for a single-interface install);
- `config.webgui_http` (medium): the web interface is served over plain HTTP;
- `config.snmp_public` (medium): SNMP is on with the community `public`;
- `config.ssh_password` (low): SSH is on and takes passwords (not keys only);
- `network.wan_port_forward` (info): a port forward on WAN from any source, named for review.

Rules are read as pfSense's filter.inc reads them: ports apply to tcp, udp and tcp/udp only (any
other protocol, or none, has no port), a floating rule keeps its direction (`out` lets nothing in),
and `<not/>` inverts its address. Port aliases are not expanded (such a rule is not judged).

Host data only: an answer that is not the reader's JSON gives an error the caller reports.
"""

from __future__ import annotations

import json
import re
from typing import Any

from src.posture.scanners.integrity import MAX_PATH

LAYER = "config"
RULESET = "posture"
MAX_ITEMS = 2000
MAX_ANSWER = 4 << 20
_NAMES = {
    "access.default_password": "An account accepts pfSense's factory password",
    "network.wan_any_rule": "A WAN rule passes anything",
    "network.wan_management": "The firewall's own management is open on WAN",
    "config.webgui_http": "The web interface is served over plain HTTP",
    "config.snmp_public": "SNMP is on with the community public",
    "config.ssh_password": "SSH takes passwords",  # pragma: allowlist secret
    "network.wan_port_forward": "A WAN port forward from anywhere",
}
_SELF = {"(self)", "wanip", "wan"}  # the firewall itself, as pfSense's rules name it
_PORT = re.compile(r"[0-9]{1,5}")  # ASCII digits only
MAX_ALIAS_DEPTH = 4  # port aliases inside port aliases posture follows
MAX_ALIAS_ENTRIES = 2048  # entries of one alias
_WITH_PORTS = {"tcp", "udp", "tcp/udp"}  # the protocols pfSense applies ports to
_TCP = {"tcp", "tcp/udp"}


class PfsenseError(ValueError):
    pass


def _finding(host_id: str, rule: str, severity: str, where: str, title: str) -> dict[str, Any]:
    return {
        "host_id": host_id,
        "layer": LAYER,
        "rule": {"id": rule, "name": _NAMES[rule], "ruleset": RULESET, "severity": severity},
        "package": {"name": "pfSense", "path": where[:MAX_PATH]},
        "title": title[:300],
        "confidence": "high",
    }


def parse(stdout: str) -> dict[str, Any]:
    """The reader's facts; raises PfsenseError for an answer it did not write, or the reason it
    gave (not a pfSense host, the configuration not readable)."""
    if len(stdout) > MAX_ANSWER:
        raise PfsenseError("the host's answer is larger than posture reads")
    try:
        facts = json.loads(stdout.strip().splitlines()[-1] if stdout.strip() else "")
    except (ValueError, RecursionError) as exc:
        raise PfsenseError("the host's answer is not the reader's JSON") from exc
    if not isinstance(facts, dict) or facts.get("v") != 1:
        raise PfsenseError("the host's answer is not the reader's JSON")
    if facts.get("error"):
        raise PfsenseError(str(facts["error"])[:80])
    return facts


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list[dict[str, Any]]:
    return [v for v in (value if isinstance(value, list) else [])[:MAX_ITEMS] if isinstance(v, dict)]


def _on_wan(rule: dict[str, Any]) -> bool:
    """A rule on WAN: its interface list names wan, or it is floating on any interface (filter.inc
    gives a floating rule whose interface is empty or `any` no interface clause: every one). Names
    are compared as filter.inc compares them: exactly."""
    interface = str(rule.get("interface") or "")
    return "wan" in interface.split(",") or (bool(rule.get("floating")) and interface in ("", "any"))


def _number(value: Any) -> int | None:
    text = str(value) if isinstance(value, str | int) and not isinstance(value, bool) else ""
    return int(text) if _PORT.fullmatch(text) else None


def _ports(facts: dict[str, Any]) -> set[int]:
    """The TCP ports the firewall's own management listens on: the web interface's and SSH's
    (filter.inc's filter_get_antilockout_ports: 443 for https, else 80, unless one is set)."""
    webgui, ssh = _dict(facts.get("webgui")), _dict(facts.get("ssh"))
    found = {_number(webgui.get("port")) or (443 if webgui.get("protocol") == "https" else 80)}
    if ssh.get("enabled"):
        found.add(_number(ssh.get("port")) or 22)
    return found


def _span(port: Any) -> tuple[int, int] | None:
    """A destination port (one, or a range a:b or a-b) as (low, high); None for an alias."""
    low, _, high = str(port).replace("-", ":").partition(":")
    first, last = _number(low), _number(high or low)
    return (first, last) if first is not None and last is not None else None


Reach = tuple[frozenset[int], bool]  # (the management ports a port names, whether it names every port)


class _Ports:
    """A rule's destination port as filter.inc reads it (filter_generate_user_rule, alias_expand): a
    number or range, or a port alias (expanded here, each alias once). None: nothing to judge (a
    port pfSense skips the rule for, a URL alias, nesting past MAX_ALIAS_DEPTH, or a cycle)."""

    def __init__(self, facts: dict[str, Any], wanted: set[int]) -> None:
        self.aliases, self.wanted = _dict(facts.get("aliases")), wanted
        self.memo: dict[str, Reach | None] = {}

    def _span(self, text: str) -> Reach | None:
        span = _span(text)
        if span is None or not 1 <= span[0] <= span[1] <= 65535:
            return None
        return frozenset(p for p in self.wanted if span[0] <= p <= span[1]), span == (1, 65535)

    def reach(self, port: Any) -> Reach | None:
        """As filter_generate_user_rule: no port, or "0" (empty to PHP), passes every port; a port or
        range is itself; a port alias is what it holds; anything else pfSense skips the rule for
        (an unresolvable port alias): None, nothing to judge."""
        text = str(port) if isinstance(port, str | int) and not isinstance(port, bool) else ""
        if text in ("", "0"):
            return frozenset(self.wanted), True
        if text in self.aliases:
            return self.alias(text, 0)
        return self._span(text)

    def alias(self, name: str, depth: int) -> Reach | None:
        if name in self.memo:
            return self.memo[name]
        self.memo[name] = None  # a cycle: not judged
        alias = _dict(self.aliases.get(name))
        if "url" in str(alias.get("type") or "").lower() or depth >= MAX_ALIAS_DEPTH:
            return None
        covered: set[int] = set()
        every = False
        for entry in str(alias.get("entries") or "").split()[:MAX_ALIAS_ENTRIES]:
            got = self.alias(entry, depth + 1) if entry in self.aliases else self._span(entry)
            if got is None and entry in self.aliases:
                return None
            if got is not None:
                covered |= got[0]
                every = every or got[1]
        self.memo[name] = frozenset(covered), every
        return self.memo[name]


def _inbound(rule: dict[str, Any]) -> bool:
    """An interface rule is always inbound; a floating one keeps its direction (empty: both) when
    <floating> is `yes`, and is inbound otherwise (filter.inc)."""
    if not rule.get("floating") or str(rule.get("floating_value", "yes")) != "yes":
        return True
    return str(rule.get("direction") or "any").lower() in ("in", "any")


def _all_ports(rule: dict[str, Any], destination: dict[str, Any], ports: _Ports) -> bool:
    """Whether the rule passes every port of what it passes: no protocol (all), or tcp/udp unrestricted."""
    protocol = str(rule.get("protocol") or "any").lower()
    reach = ports.reach(destination.get("port")) if protocol in _WITH_PORTS else None
    return protocol == "any" or (reach is not None and reach[1])


def _management(rule: dict[str, Any], destination: dict[str, Any], ports: _Ports) -> str | None:
    """What of the firewall's TCP management the rule reaches ('every port', 'port N'), or None."""
    protocol = str(rule.get("protocol") or "any").lower()
    if protocol == "any":
        return "every port"
    reach = ports.reach(destination.get("port")) if protocol in _TCP else None
    if reach is None or not (reach[0] or reach[1]):
        return None
    return "every port" if reach[1] else f"port {str(destination.get('port'))[:16]}"


def _lockout(facts: dict[str, Any], ports: set[int]) -> set[int]:
    """The anti-lockout rule's ports (filter_get_antilockout_ports): management's, and 80 for the
    redirect to HTTPS unless it is turned off."""
    webgui = _dict(facts.get("webgui"))
    redirect = webgui.get("protocol") == "https" and webgui.get("redirect", True) is not False
    return ports | ({80} if redirect else set())


def _rules(host_id: str, facts: dict[str, Any]) -> list[dict[str, Any]]:
    found, ports = [], _ports(facts)
    reach = _Ports(facts, ports)
    for n, rule in enumerate(_items(facts.get("rules")), 1):
        source, destination = _dict(rule.get("source")), _dict(rule.get("destination"))
        blocks = str(rule.get("type") or "") in ("block", "reject", "match")  # any other type passes (filter.inc)
        if blocks or rule.get("disabled") or not _on_wan(rule) or not _inbound(rule):
            continue
        if not source.get("any") or source.get("not"):
            continue
        label = f"config.xml filter rule {n}" + (f" ({str(rule.get('descr'))[:60]})" if rule.get("descr") else "")
        if destination.get("any") and not destination.get("not"):
            if _all_ports(rule, destination, reach):
                found.append(_finding(host_id, "network.wan_any_rule", "high", label,
                                      f"{label}: a WAN rule passes any source to any destination"))  # fmt: skip
        elif str(destination.get("network") or "").lower() in _SELF and not destination.get("not"):
            what = _management(rule, destination, reach)
            if what:
                found.append(_finding(host_id, "network.wan_management", "high", label,
                                      f"{label}: any source on WAN reaches the firewall itself on {what} (its web "
                                      "interface or SSH)"))  # fmt: skip
    webgui = _dict(facts.get("webgui"))
    if webgui.get("antilockout") and _number(facts.get("interfaces")) == 1:
        listed = ", ".join(str(p) for p in sorted(_lockout(facts, ports)))
        found.append(_finding(host_id, "network.wan_management", "high", "config.xml webgui anti-lockout",
                              f"pfSense has one interface and its anti-lockout rule is on: any source on WAN "
                              f"reaches the web interface and SSH (TCP {listed})"))  # fmt: skip
    for n, forward in enumerate(_items(facts.get("forwards")), 1):
        source = _dict(forward.get("source"))
        if forward.get("disabled") or not _on_wan(forward) or not source.get("any") or source.get("not"):
            continue
        port = str(_dict(forward.get("destination")).get("port") or "every port")
        label = f"config.xml port forward {n}"
        found.append(_finding(host_id, "network.wan_port_forward", "info", label,
                              f"{label}: any source on WAN reaches {str(forward.get('target'))[:64]} on {port}"))  # fmt: skip
    return found


def rule_count(facts: dict[str, Any]) -> int:
    return len(_items(facts.get("rules")))


def limits(facts: dict[str, Any]) -> list[str]:
    """What the reader did not read in full: lists it cut at its bound, accounts whose password hash
    costs more than it checks. Said, and the host is partial."""
    listed = facts.get("cut")
    cut = [str(c)[:16] for c in (listed if isinstance(listed, list) else [])[:8]]
    unchecked = [str(u.get("name") or "?")[:32] for u in _items(facts.get("users")) if u.get("unchecked")]
    return [f"the {c} list was cut short" for c in dict.fromkeys(cut)] + (
        [f"the factory password was not tried on {', '.join(unchecked[:5])} (a costly hash)"] if unchecked else [])  # fmt: skip


def judge(host_id: str, facts: dict[str, Any]) -> list[dict[str, Any]]:
    """The findings the facts give."""
    found = []
    for user in _items(facts.get("users")):
        locked = user.get("expired") and str(user.get("uid")) != "0"  # auth.inc locks expired accounts, not uid 0
        if user.get("factory") and not user.get("disabled") and not locked:
            admin = user.get("admin") is True or str(user.get("uid")) == "0"  # page-all, as auth.inc grants it
            name = str(user.get("name") or "?")[:64]
            found.append(_finding(host_id, "access.default_password", "critical" if admin else "high",
                                  f"config.xml user {name}", f"the account {name} still accepts pfSense's factory "
                                  "password" + (" (an administrator)" if admin else "")))  # fmt: skip
    webgui, snmp, ssh = _dict(facts.get("webgui")), _dict(facts.get("snmp")), _dict(facts.get("ssh"))
    if webgui.get("protocol") == "http":
        found.append(_finding(host_id, "config.webgui_http", "medium", "config.xml webgui",
                              "the web interface is served over plain HTTP: logins cross the network in clear"))  # fmt: skip
    if snmp.get("enabled") and snmp.get("public"):
        found.append(_finding(host_id, "config.snmp_public", "medium", "config.xml snmpd",
                              "SNMP is on with the read community public, which anyone may guess"))  # fmt: skip
    if ssh.get("enabled") and ssh.get("keyonly") not in ("enabled", "both"):
        found.append(_finding(host_id, "config.ssh_password", "low", "config.xml ssh",
                              "SSH is on and takes passwords, not keys only"))  # fmt: skip
    return found + _rules(host_id, facts)
