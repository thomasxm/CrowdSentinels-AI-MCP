"""Rules-of-engagement guard (plan §7.2). Every target passes through `ScopeGuard.check`.

Fails closed, in this order, each refusal carrying a machine-readable reason:
1. The scope must be present and inside its validity window.
2. Asset class: `ot_ics` is always excluded. `under_investigation` set in the inventory is
   refused too: it names no investigation an operator could acknowledge. IR holds (plan §15.2,
   src/posture/holds.py) are the acknowledgeable form, applied after this guard.
3. The connection target must be known, and no address may be ambiguous (zone index, 6to4,
   Teredo, NAT64). IPv4-mapped IPv6 counts as the IPv4 address it maps.
4. Exclusions beat everything: excluded hosts, CIDRs and DNS suffixes.
5. Perimeter: an identifier must match an include CIDR or DNS suffix. `ad_ous`, when present,
   narrow the perimeter to hosts inside those OUs.
6. Containment, on the target Ansible actually connects to: with include CIDRs, every known
   address (inventory and DNS-resolved) must be inside them; with include suffixes, a hostname
   target must be under one; with any CIDR rule, a hostname target must have resolved; a bare
   address target needs include CIDRs to be verifiable.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from src.posture.config.models import ScopeFile
from src.posture.inventory.models import Host
from src.posture.net import IPAddress, ambiguity, canonical_ip, canonical_name, dn_under, parse_dn, parse_ip

ALWAYS_EXCLUDED_ASSET_CLASSES = frozenset({"ot_ics"})
IR_HOLD_ASSET_CLASS = "under_investigation"


class ScopeStatus(str, Enum):
    MISSING = "missing"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    ACTIVE = "active"


_STATUS_REASON = {
    ScopeStatus.MISSING: "scope_missing",
    ScopeStatus.NOT_YET_VALID: "scope_not_yet_valid",
    ScopeStatus.EXPIRED: "scope_expired",
}


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reasons: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _refuse(*reasons: str) -> ScopeDecision:
    return ScopeDecision(allowed=False, reasons=reasons)


def _under(name: str, suffix: str) -> bool:
    return name == suffix or name.endswith("." + suffix)


def _addresses(host: Host) -> tuple[IPAddress, ...]:
    parsed = (parse_ip(value) for value in (*host.addresses, *host.resolved_addresses))
    return tuple(dict.fromkeys(address for address in parsed if address is not None))


class ScopeGuard:
    def __init__(self, scope: ScopeFile | None, now: Callable[[], datetime] = utc_now) -> None:
        self._scope = scope
        self._now = now
        self._include_nets = tuple(ipaddress.ip_network(c) for c in scope.include.cidrs) if scope else ()
        self._exclude_nets = tuple(ipaddress.ip_network(c) for c in scope.exclude.cidrs) if scope else ()
        self._include_ous = tuple((ou, parse_dn(ou)) for ou in scope.include.ad_ous) if scope else ()

    @property
    def scope(self) -> ScopeFile | None:
        return self._scope

    @property
    def _active_scope(self) -> ScopeFile:
        if self._scope is None:  # check() refuses before any rule is evaluated without a scope
            raise RuntimeError("scope rules evaluated without a scope")
        return self._scope

    def status(self) -> ScopeStatus:
        if self._scope is None:
            return ScopeStatus.MISSING
        now = self._now()
        if now < self._scope.valid_from:
            return ScopeStatus.NOT_YET_VALID
        if now >= self._scope.valid_until:
            return ScopeStatus.EXPIRED
        return ScopeStatus.ACTIVE

    def needs_resolution(self) -> bool:
        """Hostname targets must be DNS-resolved whenever any CIDR rule could apply to them."""
        return bool(self._include_nets or self._exclude_nets)

    def check(self, host: Host) -> ScopeDecision:
        status = self.status()
        if status is not ScopeStatus.ACTIVE:
            return _refuse(_STATUS_REASON[status])
        early = (
            self._asset_class_reason(host)
            or host.target_problem
            or (None if host.connect_name or host.addresses else "connect_target_unknown")
        )
        if early:
            return _refuse(early)
        addresses = _addresses(host)
        ambiguous = tuple(f"address_ambiguous:{a}:{why}" for a in addresses if (why := ambiguity(a)))
        if ambiguous:
            return _refuse(*ambiguous)
        excluded = self._exclusion(host, addresses)
        if excluded:
            return _refuse(excluded)
        matched = self._perimeter(host, addresses)
        if not matched:
            return _refuse("not_included")
        ou_match, ou_refusal = self._organisational_unit(host)
        if ou_refusal:
            return _refuse(ou_refusal)
        outside = self._outside(host, addresses)
        if outside:
            return _refuse(*outside)
        return ScopeDecision(allowed=True, matched=matched + ou_match)

    def _asset_class_reason(self, host: Host) -> str | None:
        excluded = ALWAYS_EXCLUDED_ASSET_CLASSES | set(self._active_scope.exclude.asset_classes)
        if host.asset_class in excluded:
            return f"asset_class_excluded:{host.asset_class}"
        if host.asset_class == IR_HOLD_ASSET_CLASS:
            return "asset_class_under_investigation"
        return None

    @staticmethod
    def _names(host: Host) -> tuple[str, ...]:
        return tuple(dict.fromkeys(n for n in (host.fqdn, host.connect_name) if n))

    def _exclusion(self, host: Host, addresses: tuple[IPAddress, ...]) -> str | None:
        rules = self._active_scope.exclude
        own_name = canonical_ip(host.name) or canonical_name(host.name) or host.name.lower()
        for identifier in dict.fromkeys((own_name, *self._names(host), *(str(a) for a in addresses))):
            if identifier in rules.hosts:
                return f"host_excluded:{identifier}"
        for address in addresses:
            for network in self._exclude_nets:
                if address in network:
                    return f"excluded_cidr:{network}:{address}"
        for name in self._names(host):
            for suffix in rules.fqdn_suffixes:
                if _under(name, suffix):
                    return f"excluded_fqdn_suffix:{suffix}"
        return None

    def _perimeter(self, host: Host, addresses: tuple[IPAddress, ...]) -> tuple[str, ...]:
        by_cidr = [f"cidr:{net}" for net in self._include_nets if any(a in net for a in addresses)]
        names = self._names(host)
        by_suffix = [
            f"fqdn_suffix:{s}" for s in self._active_scope.include.fqdn_suffixes if any(_under(n, s) for n in names)
        ]
        return tuple(by_cidr + by_suffix)

    def _organisational_unit(self, host: Host) -> tuple[tuple[str, ...], str | None]:
        if not self._include_ous:
            return (), None
        if not host.ad_ou:
            return (), "ad_ou_unknown"
        try:
            host_dn = parse_dn(host.ad_ou)
        except ValueError:
            return (), "ad_ou_invalid"
        matches = tuple(f"ad_ou:{label}" for label, ou in self._include_ous if dn_under(host_dn, ou))
        return (matches, None) if matches else ((), "outside_include_ous")

    def _outside(self, host: Host, addresses: tuple[IPAddress, ...]) -> tuple[str, ...]:
        reasons = []
        if self._include_nets:
            reasons += [
                f"address_outside_include_cidrs:{a}" for a in addresses if not any(a in n for n in self._include_nets)
            ]
        suffixes = self._active_scope.include.fqdn_suffixes
        name = host.connect_name
        if name:
            if suffixes and not any(_under(name, s) for s in suffixes):
                reasons.append(f"connect_name_outside_include_suffixes:{name}")
            if self.needs_resolution() and not host.resolved_addresses:
                reasons.append(f"connect_name_unresolved:{name}")
        elif not self._include_nets:
            reasons.append(f"connect_address_unverifiable:{addresses[0]}")
        return tuple(reasons)
