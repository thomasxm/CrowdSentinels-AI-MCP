"""Which admitted hosts can be passed safely to `ansible-playbook --limit`.

`--limit` takes *patterns*, not names: `*`, `[01:09]`, `:`, `&`, `!` and `,` change its meaning,
and a bare word also matches a group of that name. A dynamic-inventory host named `*`, or one
named like a group, would otherwise pull out-of-scope hosts into the run. Only plain names that
are not also group names are addressed; anything else is reported as not run.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from src.posture.inventory.models import Host

IMPLICIT_GROUPS = frozenset({"all", "ungrouped"})
_PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}")


def addressable(name: str) -> bool:
    return bool(_PLAIN_NAME.fullmatch(name))


def group_names(hosts: Iterable[Host]) -> frozenset[str]:
    return frozenset(group for host in hosts for group in host.groups) | IMPLICIT_GROUPS


def limit_problem(host: Host, groups: frozenset[str]) -> str | None:
    """Why this host cannot be addressed by --limit, or None if it can."""
    if not addressable(host.name):
        return "name_not_addressable"
    if host.name in groups:
        return "name_collides_with_group"
    return None
