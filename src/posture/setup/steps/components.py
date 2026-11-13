"""Steps 9, 13 and 14 (plan §17.6): pinned tools, secret-file hygiene and SSH identities."""

from __future__ import annotations

import os
import platform
import stat
from pathlib import Path

from src.posture.config.loader import load_posture_config
from src.posture.errors import ToolStoreError
from src.posture.home import ensure_private_dir
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.steps._common import PRIVATE_DIR, PRIVATE_FILE, chmod_nofollow, owned_problem
from src.posture.toolstore.lockfile import Lockfile
from src.posture.toolstore.store import ToolStore, controller_platform

KEYGEN_HINT = "install openssh-client (Debian/Ubuntu) or openssh-clients (EL)"


class ToolStoreStep(Step):
    """Every bundled tool the answers ask for is installed from the lockfile, verified and recorded."""

    id = "tool_store"
    requires = ("dirs", "config")

    def _lock(self, ctx: SetupContext) -> Lockfile:
        return ctx.active_lock

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if platform.system() != "Linux":
            return "pinned tools are Linux binaries (other controllers are for development only)"
        try:
            controller_platform()
        except ToolStoreError as exc:
            return str(exc)
        return None

    def _wanted(self, ctx: SetupContext, lock: Lockfile) -> tuple[str, ...]:
        bundled = tuple(sorted(t for t, tool in lock.tools.items() if tool.distribution == "bundled"))
        if ctx.settings.bundled_tools == "all":
            return bundled
        unknown = sorted(set(ctx.settings.bundled_tools) - set(bundled))
        if unknown:
            raise StepError(f"not bundled tools in this release's lockfile: {', '.join(unknown)}")
        return ctx.settings.bundled_tools

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        lock = self._lock(ctx)
        store = ToolStore(ctx.home, lock, load_posture_config(ctx.home).config.tool_store)
        states = {status.tool_id: status for status in store.status()}
        explicit = ctx.settings.bundled_tools != "all"
        changes = []
        for tool_id in self._wanted(ctx, lock):
            status = states[tool_id]
            if status.state == "installed":
                if not store.current_matches(tool_id):
                    changes.append(Change("point_current", tool_id, f"{status.version} (already installed)"))
                continue
            if status.state == "not_for_platform" and not explicit:
                continue
            if status.state in {"missing", "tampered"}:
                note = " (replacing a tampered copy)" if status.state == "tampered" else ""
                changes.append(Change("install_tool", tool_id, f"{status.version}{note}"))
                continue
            raise StepError(f"{tool_id}: {status.state} ({status.detail})")
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        from src.posture.service import ServiceContext, tools_install

        service_ctx = ServiceContext(home=ctx.home, now=ctx.now, lock=ctx.active_lock)
        result = tools_install(service_ctx, tuple(change.target for change in changes), ctx.actor)
        failed = [r for r in result["results"] if r["result"] not in {"installed", "already_installed"}]
        if failed:
            raise StepError("; ".join(f"{r['tool']}: {r['result']} ({r['detail']})" for r in failed))

    def describe(self, ctx: SetupContext) -> str:
        lock = self._lock(ctx)
        wanted = self._wanted(ctx, lock)
        return f"{len(wanted)} pinned tool(s) installed and verified: " + ", ".join(
            f"{tool_id} {lock.tools[tool_id].version}" for tool_id in wanted
        )


def _raise(error: OSError) -> None:
    raise StepError(f"cannot inspect {error.filename}: {error.strerror}")


class SecretsStep(Step):
    """Files under `<home>/secrets` are regular, ours and private. Setup never creates secret
    values: they come from `*_FILE` variables or files the operator puts there."""

    id = "secrets"
    requires = ("dirs",)

    def _entries(self, ctx: SetupContext) -> list[tuple[Path, os.stat_result]]:
        root = ctx.home.root / "secrets"
        if not root.is_dir() or root.is_symlink():
            return []
        found = []
        for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=_raise):
            for name in sorted(dirnames + filenames):
                path = Path(directory) / name
                found.append((path, os.lstat(path)))
        return found

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = []
        for path, info in self._entries(ctx):
            problem = owned_problem(path, info)
            if problem:
                raise StepError(problem)
            want = PRIVATE_DIR if stat.S_ISDIR(info.st_mode) else PRIVATE_FILE
            mode = stat.S_IMODE(info.st_mode)
            if mode & 0o077:
                changes.append(Change("chmod", str(path), f"{oct(mode)} -> {oct(want)} (readable by others)"))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            path = Path(change.target)
            chmod_nofollow(path, PRIVATE_DIR if path.is_dir() else PRIVATE_FILE)

    def describe(self, ctx: SetupContext) -> str:
        files = sum(1 for _, info in self._entries(ctx) if stat.S_ISREG(info.st_mode))
        return f"{files} secret file(s), all private to the posture user"


class IdentitiesStep(Step):
    """ed25519 key pairs posture connects with. Missing pairs are generated; existing keys are
    never overwritten. Their public halves go to the organisation's SSH CA or `authorized_keys`."""

    id = "identities"
    requires = ("preflight", "dirs", "config")

    def _names(self, ctx: SetupContext) -> tuple[str, ...]:
        remediation = load_posture_config(ctx.home).config.remediation.enabled
        return ("scan-linux", "patch-linux") if remediation else ("scan-linux",)

    def _keygen(self, ctx: SetupContext) -> str:
        binary = ctx.which("ssh-keygen")
        if binary is None:
            raise StepError(f"ssh-keygen not found: {KEYGEN_HINT}")
        return binary

    def key_path(self, ctx: SetupContext, name: str) -> Path:
        return ctx.home.root / "ssh" / f"id_ed25519_{name}"

    def _public_from_private(self, ctx: SetupContext, private: Path) -> str:
        result = ctx.run([self._keygen(ctx), "-y", "-P", "", "-f", str(private)])
        fields = result.stdout.split()
        if result.returncode != 0 or len(fields) < 2:
            raise StepError(f"cannot read {private} (passphrase-protected, or not a private key)")
        return " ".join(fields[:2])

    def _plan_one(self, ctx: SetupContext, name: str) -> list[Change]:
        private = self.key_path(ctx, name)
        public = private.with_name(private.name + ".pub")
        private_key, public_key = read_regular(private), read_regular(public)
        if private_key is None:
            if public_key is not None:
                raise StepError(f"{public} exists without its private key: move it away (setup never overwrites keys)")
            return [Change("generate_key", str(private), f"ed25519 key pair for {name}")]
        derive = Change("write_public_key", str(public), "derived from the private key")
        mode = stat.S_IMODE(private.stat().st_mode)
        if mode & 0o077:
            # ssh-keygen refuses to read a key others can read, so fix the mode first; the public
            # key is compared on the verifying plan after apply.
            chmod = Change("chmod", str(private), f"{oct(mode)} -> {oct(PRIVATE_FILE)}")
            return [chmod] if public_key is not None else [chmod, derive]
        derived = self._public_from_private(ctx, private)
        if public_key is None:
            return [derive]
        if " ".join(public_key.decode(errors="replace").split()[:2]) != derived:
            raise StepError(f"{public} does not match {private.name}: fix or move them (setup never overwrites keys)")
        return []

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        self._keygen(ctx)
        return tuple(change for name in self._names(ctx) for change in self._plan_one(ctx, name))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        keygen = self._keygen(ctx)
        for change in changes:
            target = Path(change.target)
            if change.action == "generate_key":
                ensure_private_dir(target.parent)
                name = target.name.removeprefix("id_ed25519_")
                argv = [
                    keygen,
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    f"crowdsentinel-posture-{name}",
                    "-f",
                    str(target),
                ]
                result = ctx.run(argv)
                if result.returncode != 0:
                    raise StepError(f"ssh-keygen failed for {name}: {result.stderr.strip()[:200]}")
            elif change.action == "chmod":
                chmod_nofollow(target, PRIVATE_FILE)
            elif change.action == "write_public_key":
                private = target.with_name(target.name.removesuffix(".pub"))
                name = private.name.removeprefix("id_ed25519_")
                derived = self._public_from_private(ctx, private)
                atomic_write(target, f"{derived} crowdsentinel-posture-{name}\n".encode(), 0o644)

    def describe(self, ctx: SetupContext) -> str:
        keygen = self._keygen(ctx)
        prints = []
        for name in self._names(ctx):
            public = self.key_path(ctx, name).with_name(f"id_ed25519_{name}.pub")
            fields = ctx.run([keygen, "-l", "-f", str(public)]).stdout.split()
            prints.append(f"{name} {fields[1] if len(fields) > 1 else '?'} ({public})")
        return "; ".join(prints)
