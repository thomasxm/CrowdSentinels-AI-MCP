"""What setup cannot do for the user: the last thing `./setup.sh --with/--only posture` prints.

A first-time user misses these in the step log above it. The home is found the way setup finds it
(the answers file, --mode, the environment), and the scope and inventory are judged by doctor's own
checks, so only the steps still outstanding are listed, as commands that work from a new shell.
Placing the public keys on the targets is always listed: no controller can see a target's
authorized_keys.

A system-mode install prints nothing: its operators use the crowdsentinel-posture wrappers, and
setup's own summary lists what is left there.

Run by setup.sh as `python -m src.posture.setup.next_steps --cli <the installed crowdsentinel>`,
followed by setup's posture options. It always exits 0: a reminder never changes setup's result.
Project modules are imported inside main's guard, so even an import failure is one line.
"""

from __future__ import annotations

import argparse
import shlex
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from src.posture.doctor import Check
    from src.posture.home import PostureHome

CLI = "crowdsentinel"
INDENT = "     "
SCOPE_KEY, INVENTORY_KEY = "posture.scope_file", "posture.inventory_sources"


@dataclass(frozen=True)
class Install:
    """What this setup run installed: the home, the CLI it put in the checkout, its answers file,
    the --mode it was given, the home a new shell would reach with the same answers (rerun_home),
    and which answers keys the file already sets."""

    home: PostureHome
    user_home: Path
    cli_path: Path
    answers: Path | None = None
    mode: str | None = None
    rerun_home: Path | None = None
    answers_set: frozenset[str] = frozenset()

    @property
    def checkout(self) -> Path:
        return self.cli_path.parent.parent.parent  # <checkout>/.venv/bin/crowdsentinel


def _posture(install: Install) -> str:
    """The command prefix that reaches this home from a new shell (no CROWDSENTINEL_POSTURE_* set)."""
    default = (install.user_home / ".crowdsentinel" / "posture").absolute()
    root = install.home.root.absolute()
    if root == default:
        return f"{CLI} posture"
    if install.home.tenant and root.parent.parent == default:
        return f"{CLI} posture --tenant {install.home.tenant}"
    return f"CROWDSENTINEL_POSTURE_HOME={shlex.quote(str(root))} {CLI} posture"


def _rerun(install: Install) -> str:
    """`setup.sh` again with the same answers and --mode, reaching this home from a new shell."""
    parts = [str(install.checkout / "setup.sh"), "--only", "posture", "--answers", str(install.answers)]
    parts += ["--mode", install.mode] if install.mode else []
    command = shlex.join(parts)
    root = install.home.root.absolute()
    if install.rerun_home is None or install.rerun_home.absolute() != root:  # env chose the home
        command = f"CROWDSENTINEL_POSTURE_HOME={shlex.quote(str(root))} {command}"
    return command


def _scope_reason(install: Install, scope: Check) -> str:
    # doctor's own detail names a fix (`scope import`), which is not the fix for an answers-file install
    return "No scope imported, so every host is refused" if not install.home.scope_file.exists() else scope.detail


def _inventory_reason(inventory: Check) -> str:
    from src.posture.doctor import WARN

    return "No inventory configured" if inventory.status == WARN else f"Inventory: {inventory.detail}"


def _from_answers(install: Install, scope: Check | None, inventory: Check | None) -> str:
    reasons = [_scope_reason(install, scope)] if scope else []
    reasons += [_inventory_reason(inventory)] if inventory else []
    lines = [f"{'. '.join(reasons)}."]
    pending = install.home.posture_file.with_name("posture.yaml.new")
    if inventory and pending.exists():  # setup never overwrites a hand-edited posture.yaml
        lines.append(f"posture.yaml was edited by hand, so setup wrote its answers to {pending}: merge them in.")
    unset = [key for key, check in ((SCOPE_KEY, scope), (INVENTORY_KEY, inventory)) if check]
    unset = [key for key in unset if key not in install.answers_set]
    if unset:
        lines.append(f"Set {' and '.join(unset)} in {install.answers}.")
    lines.append(f"Then re-run:  {_rerun(install)}")
    return f"\n{INDENT}".join(lines)


def _scope_and_inventory_steps(install: Install, now: Callable[[], datetime]) -> tuple[str, ...]:
    from src.posture.doctor import FAIL, OK, _inventory_sources, _scope
    from src.posture.service import ServiceContext

    ctx = ServiceContext(home=install.home, now=now)
    scope, inventory = _scope(ctx), _inventory_sources(ctx)
    scope_due = scope if scope.status == FAIL else None  # a scope that starts later is only a warning
    inventory_due = inventory if inventory.status != OK else None
    if not scope_due and not inventory_due:
        return ()
    if install.answers is not None:  # setup ran from an answers file: change it, not the controller
        return (_from_answers(install, scope_due, inventory_due),)
    posture = _posture(install)
    if inventory_due and not install.home.scope_file.exists():  # nothing set up yet: the wizard asks both
        return (
            f"No scope and no inventory yet, so every host is refused. Answer a few questions:\n"
            f"{INDENT}{posture} quickstart\n"
            f"{INDENT}(it writes both, imports the scope and runs setup with your answers)",
        )
    steps = []
    if scope_due:
        steps.append(
            f"{_scope_reason(install, scope)}.\n{INDENT}Import a current, signed scope:  {posture} scope import FILE"
        )
    if inventory_due:
        steps.append(
            f"{_inventory_reason(inventory)}.\n{INDENT}List your Ansible inventory under "
            f"inventory.sources in {install.home.posture_file}, then check:\n"
            f"{INDENT}{posture} inventory resolve all"
        )
    return tuple(steps)


def _keys_step(install: Install) -> str | None:
    # the key pairs setup's identities step generates: <home>/ssh/id_ed25519_<name>
    keys = sorted((install.home.root / "ssh").glob("id_ed25519_*.pub"))
    if not keys:
        return None
    listed = "\n".join(f"{INDENT}{key.name.removeprefix('id_ed25519_').removesuffix('.pub'):<12} {key}" for key in keys)
    guide = install.checkout / "docs" / "POSTURE.md"
    return (
        "Put each public key on its account on every target, with your own provisioning or posture's\n"
        f'{INDENT}onboarding plan ({guide}, "Preparing targets"):\n'
        f"{listed}\n{INDENT}then check:  {_posture(install)} check-access all"
    )


def next_steps(install: Install, *, on_path: bool, now: Callable[[], datetime] | None = None) -> tuple[str, ...]:
    from src.posture.scope import utc_now

    path_step = None if on_path else f"Put the CLI on your PATH:  source {install.cli_path.parent / 'activate'}"
    steps = (path_step, *_scope_and_inventory_steps(install, now or utc_now), _keys_step(install))
    return tuple(step for step in steps if step)


def render(steps: Sequence[str]) -> str:
    if not steps:
        return ""
    numbered = [f"  {number}. {step}" for number, step in enumerate(steps, 1)]
    return "\n".join(["", "Posture: what is left for you", *numbered, ""]) + "\n"


def _install(args: argparse.Namespace) -> Install | None:
    """The home setup just worked on, resolved exactly as `posture setup` resolves it."""
    from src.posture.setup.answers import load_answers, resolve_settings

    if args.answers == Path("-"):  # setup read it from stdin, which is gone
        return None
    answers = load_answers(args.answers) if args.answers else None
    answers_dir = args.answers.resolve().parent if args.answers else None
    settings = resolve_settings(answers, answers_dir=answers_dir, mode_flag=args.mode)
    if settings.mode == "system":
        return None
    if answers is None:
        return Install(home=settings.home, user_home=settings.user_home, cli_path=args.cli)
    new_shell = resolve_settings(answers, answers_dir=answers_dir, mode_flag=args.mode,
                                 env={"HOME": str(settings.user_home)})  # fmt: skip
    given = ((SCOPE_KEY, answers.posture.scope_file), (INVENTORY_KEY, answers.posture.inventory_sources))
    return Install(
        home=settings.home,
        user_home=settings.user_home,
        cli_path=args.cli,
        answers=args.answers.resolve(),
        mode=args.mode,
        rerun_home=new_shell.home.root,
        answers_set=frozenset(key for key, value in given if value),
    )


def _same_file(found: str | None, cli_path: Path) -> bool:
    return found is not None and Path(found).resolve() == cli_path.resolve()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.posture.setup.next_steps", allow_abbrev=False)
    parser.add_argument("--cli", required=True, type=Path, help="the crowdsentinel CLI setup installed")
    parser.add_argument("--answers", type=Path, help="setup's answers file, as setup was given it")
    parser.add_argument("--mode", help="setup's --mode, as setup was given it")
    args, _ = parser.parse_known_args(argv)  # setup's other options do not move the home
    try:
        install = _install(args)
        if install is not None:
            on_path = _same_file(shutil.which(CLI), args.cli)
            print(render(next_steps(install, on_path=on_path)), end="")
    except Exception as exc:  # noqa: BLE001 - a reminder never fails setup or prints a traceback
        print(f"posture next steps unavailable: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
