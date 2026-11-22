"""Selectors (`all`, `group:<name>`, `host:<name>`, `handoff:<id>`) resolved against inventory, through the guard.

Hostname connection targets are DNS-resolved (only for the selected hosts, and only when a CIDR
rule could apply) so the guard checks where Ansible would really connect. DNS can change before a
run starts, so executors re-check at connect time (later phases).
"""

from __future__ import annotations

import re
import socket
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace

from src.posture.errors import SelectorError
from src.posture.holds import holds_on, needs_addresses
from src.posture.inventory.models import Host
from src.posture.net import canonical_ip, canonical_name
from src.posture.scope import ScopeGuard
from src.shared.holds_schema import Hold

__all__ = ["Resolution", "Resolver", "Selector", "SelectorError", "dns_resolver", "parse_selector", "resolve"]

Resolver = Callable[[str], tuple[str, ...]]
MAX_DNS_WORKERS = 32  # bounded parallelism for large selections; the system resolver does the rest
_SELECTOR = re.compile(
    r"all|group:[A-Za-z0-9_][A-Za-z0-9_-]{0,127}|host:[A-Za-z0-9_.:-]{1,253}|handoff:[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
)


@dataclass(frozen=True)
class Selector:
    kind: str  # all | group | host | handoff
    value: str | None
    raw: str
    members: frozenset[str] = frozenset()  # handoff: the inventory hosts it names (src/posture/handoff.py)


@dataclass(frozen=True)
class Admission:
    host: Host
    matched: tuple[str, ...]
    acknowledged_holds: tuple[str, ...] = ()  # investigation ids the operator acknowledged for this run


@dataclass(frozen=True)
class Refusal:
    host: Host
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Resolution:
    selector: Selector
    matched: int
    admitted: tuple[Admission, ...]
    refused: tuple[Refusal, ...]
    held_investigations: frozenset[str] = frozenset()  # holds found on hosts the scope admits

    @property
    def in_scope(self) -> tuple[Host, ...]:
        return tuple(admission.host for admission in self.admitted)


def parse_selector(raw: str) -> Selector:
    text = (raw or "").strip()
    if not _SELECTOR.fullmatch(text):
        raise SelectorError(
            f"invalid selector {text[:80]!r}: use 'all', 'group:<name>', 'host:<name>' or 'handoff:<investigation>'"
        )
    if text == "all":
        return Selector(kind="all", value=None, raw=text)
    kind, value = text.split(":", 1)
    return Selector(kind=kind, value=value, raw=text)


def dns_resolver(name: str) -> tuple[str, ...]:
    """System resolver: every A/AAAA answer, canonicalised. Failure means no answers."""
    try:
        answers = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return ()
    return tuple(dict.fromkeys(a for a in (canonical_ip(info[4][0]) for info in answers) if a))


def _matches(selector: Selector, host: Host) -> bool:
    if selector.kind == "all":
        return True
    if selector.kind == "group":
        return selector.value in host.groups
    if selector.kind == "handoff":
        return host.name in selector.members
    wanted = canonical_ip(selector.value) or canonical_name(selector.value) or (selector.value or "").lower()
    return wanted in {host.name.lower(), host.fqdn, host.connect_name, *host.addresses}


def _with_dns(hosts: Sequence[Host], resolver: Resolver) -> tuple[Host, ...]:
    names = sorted({host.connect_name for host in hosts if host.connect_name})
    if not names:
        return tuple(hosts)
    with ThreadPoolExecutor(max_workers=min(MAX_DNS_WORKERS, len(names))) as pool:
        answers = dict(zip(names, pool.map(resolver, names)))
    return tuple(
        replace(host, resolved_addresses=tuple(answers.get(host.connect_name, ()))) if host.connect_name else host
        for host in hosts
    )


def resolve(
    selector: Selector,
    hosts: Sequence[Host],
    guard: ScopeGuard,
    resolver: Resolver | None = dns_resolver,
    *,
    holds: Sequence[Hold] = (),
    acknowledged: frozenset[str] = frozenset(),
) -> Resolution:
    """Scope guard first, then IR holds (`holds` = the active ones): a held host is admitted only
    when every investigation holding it is in `acknowledged`."""
    selected: Sequence[Host] = [host for host in hosts if _matches(selector, host)]
    if resolver is not None and (guard.needs_resolution() or needs_addresses(holds)):
        selected = _with_dns(selected, resolver)
    admitted: list[Admission] = []
    refused: list[Refusal] = []
    held: set[str] = set()
    for host in selected:
        decision = guard.check(host)
        if not decision.allowed:
            refused.append(Refusal(host, decision.reasons))
            continue
        found = holds_on(host, holds)
        held.update(found.investigations)
        reasons = [f"ir_hold:{i}" for i in found.held if i not in acknowledged]
        reasons += [f"ir_hold_unverifiable:{i}" for i in found.unverifiable if i not in acknowledged]
        if reasons:
            refused.append(Refusal(host, tuple(reasons)))
        else:
            admitted.append(Admission(host, decision.matched, found.investigations))
    return Resolution(
        selector=selector,
        matched=len(selected),
        admitted=tuple(admitted),
        refused=tuple(refused),
        held_investigations=frozenset(held),
    )
