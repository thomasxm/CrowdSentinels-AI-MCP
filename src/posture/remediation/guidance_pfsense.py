"""The fix for a pfSense finding (src/posture/scanners/pfsense.py): the change, where to make it
in the web GUI, and the shell command on the firewall where pfSense has one.
"""

from __future__ import annotations

from typing import Any

GUI = {
    "access.default_password": ("Give the account a new password, unique and long (System > User Manager).",
                                ["pfSsh.php playback changepassword <account>    # at the console or over SSH"]),
    "config.webgui_http": ("Serve the web GUI over HTTPS only (System > Advanced > Admin Access: Protocol HTTPS).", []),
    "config.snmp_public": ("Change the SNMP community from `public`, or turn SNMP off (Services > SNMP).", []),
    "config.ssh_password": ("Let SSH take keys only (System > Advanced > Admin Access: SSHd Key Only), once every "
                            "administrator has a key in System > User Manager.", []),
    "network.wan_any_rule": ("Disable or narrow the WAN rule that passes any traffic (Firewall > Rules > WAN).", []),
    "network.wan_management": ("Close the web GUI and SSH to the WAN: disable the WAN rule that reaches them "
                               "(Firewall > Rules > WAN), or the anti-lockout rule on a one-interface firewall "
                               "(System > Advanced > Admin Access).", []),
    "network.wan_port_forward": ("Limit the port forward to the sources that need it (Firewall > NAT).", []),
}  # fmt: skip


AUTOMATED = ("network.wan_any_rule", "config.webgui_http", "config.snmp_public", "config.ssh_password")


def route(finding: dict[str, Any]) -> tuple[str, list[str], str | None, str | None]:
    """(change, commands, the plan layer that makes it, why not): the pfSense plan (`--layer config`
    on pfSense hosts) disables a WAN rule, turns HTTPS on, SNMP off and SSH to keys only."""
    rule = str((finding.get("rule") or {}).get("id") or "")
    path = str((finding.get("package") or {}).get("path") or "")
    change, commands = GUI.get(rule, ("Follow the finding (pfSense's web GUI).", []))
    automated = rule in AUTOMATED or (rule == "network.wan_management" and path.startswith("config.xml filter rule"))
    if automated:
        return change, commands, "config", None
    why = {"access.default_password": "posture never chooses a password",  # pragma: allowlist secret (a rule id)
           "network.wan_management": "turning the anti-lockout rule off can lock you out",
           "network.wan_port_forward": "inventory: a forward someone made"}.get(rule, "posture has no fix for it")  # fmt: skip
    return change, commands, None, why
