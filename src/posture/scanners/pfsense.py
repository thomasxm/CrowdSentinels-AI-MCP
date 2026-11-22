"""pfSense configuration, judged on the controller from the facts the host's own PHP reads out of
/cf/conf/config.xml (collect_pfsense_config.yml, files/pfsense_facts.php): no secret leaves the
host. What the configuration itself says, never a guess:

- `access.default_password` (critical for an administrator, else high): an enabled account still
  accepts pfSense's documented factory password (checked on the host with its own crypt);
- `network.wan_any_rule` (high): an enabled WAN rule passes any source to any destination;
- `network.wan_management` (high): an enabled WAN rule lets any source reach the firewall itself
  (`(self)`, the WAN address) on the web interface's or SSH's port, or on every port;
- `config.webgui_http` (medium): the web interface is served over plain HTTP;
- `config.snmp_public` (medium): SNMP is on with the community `public`;
- `config.ssh_password` (low): SSH is on and takes passwords (not keys only);
- `network.wan_port_forward` (info): a port forward on WAN from any source, named for review.

Host data only: an answer that is not the reader's JSON gives an error the caller reports.
"""

from __future__ import annotations

import json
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
    return "wan" in str(rule.get("interface") or "").lower().split(",")


def _ports(facts: dict[str, Any]) -> set[str]:
    """The ports the firewall's own management listens on: the web interface's and SSH's."""
    webgui, ssh = _dict(facts.get("webgui")), _dict(facts.get("ssh"))
    gui = str(webgui.get("port") or ("80" if webgui.get("protocol") == "http" else "443"))
    found = {gui}
    if ssh.get("enabled"):
        found.add(str(ssh.get("port") or "22"))
    return found


def _reaches(port: str, wanted: set[str]) -> bool:
    """Whether a rule's destination port (one, a range a:b or a-b, or empty: every port) covers one wanted."""
    if not port:
        return True
    low, _, high = port.replace("-", ":").partition(":")
    if not (low.isdigit() and (not high or high.isdigit())):
        return False  # an alias: posture does not expand it (said in the title of nothing)
    return any(int(low) <= int(p) <= int(high or low) for p in wanted if p.isdigit())


def _rules(host_id: str, facts: dict[str, Any]) -> list[dict[str, Any]]:
    found, ports = [], _ports(facts)
    for n, rule in enumerate(_items(facts.get("rules")), 1):
        source, destination = _dict(rule.get("source")), _dict(rule.get("destination"))
        if rule.get("type") != "pass" or rule.get("disabled") or not _on_wan(rule):
            continue
        if not source.get("any") or source.get("not"):
            continue
        label = f"config.xml filter rule {n}" + (f" ({str(rule.get('descr'))[:60]})" if rule.get("descr") else "")
        if destination.get("any") and not destination.get("not"):
            found.append(_finding(host_id, "network.wan_any_rule", "high", label,
                                  f"{label}: a WAN rule passes any source to any destination"))  # fmt: skip
        elif str(destination.get("network") or "").lower() in _SELF and _reaches(
            str(destination.get("port") or ""), ports
        ):
            what = f"port {destination.get('port')}" if destination.get("port") else "every port"
            found.append(_finding(host_id, "network.wan_management", "high", label,
                                  f"{label}: any source on WAN reaches the firewall itself on {what} (its web "
                                  "interface or SSH)"))  # fmt: skip
    for n, forward in enumerate(_items(facts.get("forwards")), 1):
        source = _dict(forward.get("source"))
        if forward.get("disabled") or not _on_wan(forward) or not source.get("any") or source.get("not"):
            continue
        port = str(_dict(forward.get("destination")).get("port") or "every port")
        label = f"config.xml port forward {n}"
        found.append(_finding(host_id, "network.wan_port_forward", "info", label,
                              f"{label}: any source on WAN reaches {str(forward.get('target'))[:64]} on {port}"))  # fmt: skip
    return found


def judge(host_id: str, facts: dict[str, Any]) -> list[dict[str, Any]]:
    """The findings the facts give."""
    found = []
    for user in _items(facts.get("users")):
        if user.get("factory") and not user.get("disabled"):
            admin = str(user.get("uid")) == "0" or "admins" in str(user.get("groups") or "").split(",")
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
