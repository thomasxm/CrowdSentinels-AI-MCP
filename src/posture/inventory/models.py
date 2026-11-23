"""Host identity as posture sees it.

Only identity fields are kept. Inventory vars (which can hold connection secrets such as
`ansible_password`) never leave the inventory adapter.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

UNKNOWN_ASSET_CLASS = "unknown"


@dataclass(frozen=True)
class Host:
    name: str
    host_id: str
    fqdn: str | None
    addresses: tuple[str, ...]
    groups: tuple[str, ...]
    asset_class: str
    connection: str | None
    ad_ou: str | None = None
    connect_name: str | None = None  # hostname Ansible connects to, when it is not an IP address
    resolved_addresses: tuple[str, ...] = ()  # DNS answers for connect_name, filled before the guard runs
    shell_type: str | None = None  # ansible_shell_type (Windows over OpenSSH uses powershell)
    connect_target: str | None = None  # exactly what Ansible will connect to (pinned at run time)
    target_problem: str | None = None  # e.g. connect_target_ambiguous: the guard refuses the host
    publicly_exposed: bool | None = None  # posture_publicly_exposed (BOD 26-04); None = not stated
    mission_impact: str | None = None  # posture_mission_impact: low | medium | high (SSVC)
    patch_user: str | None = None  # posture_patch_user: the patch identity (remediation only)
    patch_key: bool = False  # whether posture_patch_private_key_file is set (the path is not kept)
    patch_password: bool = False  # Windows: whether posture_patch_password_file is set (the path is not kept)
    onboard_user: str | None = None  # posture_onboard_user: the organisation's admin account (onboarding only)
    onboard_key: bool = False  # whether posture_onboard_private_key_file is set (the path is not kept)
    criticality: str | None = None  # posture_criticality: low | medium | high | critical
    health_checks: tuple[tuple[str, str], ...] = ()  # posture_health_checks: (type, target)
    health_problem: str | None = None  # why posture_health_checks could not be used (apply refuses the host)
    ring: str | None = None  # posture_ring: the rollout ring (remediation.rings), recorded in plans
    platform: str | None = None  # posture_platform: freebsd (no Python: posture's raw-command collector)
    audit_user: str | None = None  # posture_audit_user: Windows administrator for read-only audit checks
    audit_password: bool = False  # whether posture_audit_password_file is set (the path is not kept)
    # non-secret connection settings (CONNECT_VARS), scalars only: what an external executor's
    # inventory needs besides the pinned target; never a password, key file or ssh argument
    connect_vars: tuple[tuple[str, Any], ...] = ()
    ad_domain: str | None = None  # posture_ad_domain: the AD domain this host may speak for (the `ad` layer)
    # the SSH keys posture logs in with (fingerprints of the `.pub` beside each key file the
    # inventory names; never the key file itself): a host fix never disables one of them.
    # None: posture cannot tell (a key file with no `.pub` beside it, or no key file named)
    login_keys: tuple[str, ...] | None = None

    @property
    def has_audit_identity(self) -> bool:
        """A Windows host posture may read administrator-only settings on (PSRP, its audit account)."""
        return bool(self.audit_user and self.audit_password and self.connection == "psrp")

    @property
    def has_windows_patch_identity(self) -> bool:
        """A Windows host posture may install approved updates on (PSRP, its patch account)."""
        return bool(self.patch_user and self.patch_password and self.connection == "psrp")

    @property
    def is_windows(self) -> bool:
        return self.connection in {"psrp", "winrm"} or self.shell_type in {"powershell", "cmd"}

    @property
    def is_freebsd(self) -> bool:
        """Declared FreeBSD (`posture_platform: freebsd`): reached with raw commands only, as FreeBSD
        has no Python to run Ansible modules; the host's own `uname` must agree."""
        return self.platform == "freebsd" and not self.is_windows

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host_id": self.host_id,
            "fqdn": self.fqdn,
            "addresses": list(self.addresses),
            "groups": list(self.groups),
            "asset_class": self.asset_class,
            "connection": self.connection,
            "ad_ou": self.ad_ou,
            "connect_name": self.connect_name,
            "resolved_addresses": list(self.resolved_addresses),
            "shell_type": self.shell_type,
            "connect_target": self.connect_target,
        }
