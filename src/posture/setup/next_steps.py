"""What setup cannot do for the user: the last thing `./setup.sh --with/--only posture` prints.

A first-time user misses these in the step log above it. Each step is listed only while it is still
outstanding in the posture home. Placing the public keys on the targets is always listed: no
controller can see another host's authorized_keys.

Run by setup.sh as `python -m src.posture.setup.next_steps --cli <the installed crowdsentinel>`.
It always exits 0: a reminder never changes setup's result.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

from src.posture.config.loader import load_posture_config
from src.posture.errors import ConfigError
from src.posture.home import PostureHome, resolve_home

CLI = "crowdsentinel"
INDENT = "     "


def _posture(home: PostureHome) -> str:
    """The command prefix for this home: a new shell has no CROWDSENTINEL_POSTURE_TENANT set."""
    return f"{CLI} posture --tenant {home.tenant}" if home.tenant else f"{CLI} posture"


def _same_file(found: str | None, cli_path: Path) -> bool:
    return found is not None and Path(found).resolve() == cli_path.resolve()


def _inventory_configured(home: PostureHome) -> bool | None:
    """True/False, or None when posture.yaml cannot be read."""
    try:
        return bool(load_posture_config(home).config.inventory.sources)
    except ConfigError:
        return None


def _scope_and_inventory_step(home: PostureHome) -> str | None:
    scope = home.scope_file.is_file()
    inventory = _inventory_configured(home)
    if inventory is None:
        return f"posture.yaml cannot be read; this shows why:  {_posture(home)} doctor"
    if scope and inventory:
        return None
    if not scope and not inventory:
        what = "Write the signed scope (what may be scanned) and the inventory (which hosts)"
    elif not scope:
        what = "Write the signed scope (what may be scanned)"
    else:
        what = "Write the inventory (which hosts to scan)"
    refused = "; until then every host is refused" if not scope else ""
    return (
        f"{what}{refused}:\n{INDENT}{_posture(home)} quickstart\n"
        f"{INDENT}(it asks the questions, imports the scope and re-runs this setup)"
    )


def _keys_step(home: PostureHome) -> str | None:
    # the key pairs setup's identities step generates: <home>/ssh/id_ed25519_<name>
    keys = sorted((home.root / "ssh").glob("id_ed25519_*.pub"))
    if not keys:
        return None
    listed = "\n".join(f"{INDENT}{key.name.removeprefix('id_ed25519_').removesuffix('.pub'):<12} {key}" for key in keys)
    return (
        "Put each public key on its account on every target (your provisioning's job; posture cannot):\n"
        f"{listed}\n{INDENT}then check:  {_posture(home)} check-access all"
    )


def next_steps(home: PostureHome, *, cli_path: Path, on_path: bool) -> tuple[str, ...]:
    path_step = None if on_path else f"Put the CLI on your PATH:  source {cli_path.parent / 'activate'}"
    steps = (path_step, _scope_and_inventory_step(home), _keys_step(home))
    return tuple(step for step in steps if step)


def render(steps: Sequence[str]) -> str:
    if not steps:
        return ""
    numbered = [f"  {number}. {step}" for number, step in enumerate(steps, 1)]
    return "\n".join(["", "Posture: what is left for you", *numbered, ""]) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.posture.setup.next_steps", description=__doc__)
    parser.add_argument("--cli", required=True, type=Path, help="the crowdsentinel CLI setup installed")
    args = parser.parse_args(argv)
    try:
        home = resolve_home()
    except ConfigError as exc:
        print(f"posture next steps unavailable: {exc}", file=sys.stderr)
        return 0
    on_path = _same_file(shutil.which(CLI), args.cli)
    print(render(next_steps(home, cli_path=args.cli, on_path=on_path)), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
