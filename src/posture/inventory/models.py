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
        }
