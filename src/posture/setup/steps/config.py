"""Steps 5-7: posture.yaml, the scope, and Ansible configuration plus host-key trust."""

from __future__ import annotations

import base64
import binascii
from functools import reduce
from pathlib import Path
from typing import Any

import yaml

from src.posture.config.loader import load_posture_config, parse_posture_config, parse_scope, read_limited
from src.posture.config.models import PostureConfig
from src.posture.errors import ConfigError, LedgerError
from src.posture.ledger import read_entries, recorded_scope_sha
from src.posture.scope import ScopeGuard, ScopeStatus
from src.posture.setup.answers import read_source
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, plan_managed, read_regular, replace_block, sha256
from src.posture.setup.steps._common import apply_managed, managed_changes
from src.posture.toolstore.galaxy import collections_path_value

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
SCOPE_EXAMPLE = TEMPLATES / "scope.yaml.example"
CONFIG_HEADER = (
    b"# posture.yaml, written by `crowdsentinel posture setup` from its answers file.\n"
    b"# Edit freely: setup never overwrites your edits. When its answers differ from this file, it\n"
    b"# writes posture.yaml.new next to it and reports the difference.\n"
)
SCOPE_HELP = (
    "no scope imported, so every target is refused. Write one from {example} with your approving "
    "authority, then run `crowdsentinel posture scope import <file>` (or set posture.scope_file in the "
    "answers file)"
)


IR_HOLDS_FILE = "~/.crowdsentinel/ir/holds.json"  # written by the IR side (src/storage/ir_holds.py)


def _with_ir_holds(desired: dict[str, Any], ctx: SetupContext) -> dict[str, Any]:
    """User mode: posture reads the holds IR writes (place_ir_hold, `crowdsentinel handoff hold`)
    unless posture.yaml or the answers already name a holds file (or null). System mode runs as
    another user: the operator names IR's file and its owner (ir_bridge.holds_owners).
    2026-12-06: holds_file was never set, so held hosts were never protected (doctor: ir_holds)."""
    bridge = desired.get("ir_bridge")
    if ctx.system or (isinstance(bridge, dict) and "holds_file" in bridge):
        return desired
    return _set(desired, (("ir_bridge", "holds_file"), IR_HOLDS_FILE))


def _plain(value: Any) -> Any:
    return [_plain(item) for item in value] if isinstance(value, tuple | list) else value


def _set(data: dict[str, Any], item: tuple[tuple[str, ...], Any]) -> dict[str, Any]:
    """`data` with the value at a key path replaced (a new mapping; `data` is not modified)."""
    (key, *rest), value = item
    if not rest:
        return {**data, key: _plain(value)}
    found = data.get(key)
    inner = found if isinstance(found, dict) else {}
    return {**data, key: _set(inner, (tuple(rest), value))}


class ConfigStep(Step):
    """posture.yaml carries the answers. Installed values the answers leave out are kept."""

    id = "config"
    requires = ("dirs",)

    def _desired(self, ctx: SetupContext) -> bytes | None:
        path = ctx.home.posture_file
        current = read_regular(path)
        try:
            installed = parse_posture_config(current, path)[0] if current is not None else {"config_version": 1}
        except ConfigError as exc:
            raise StepError(f"{exc}; setup never rewrites an invalid file: fix it first") from exc
        desired = reduce(_set, ctx.settings.config_overrides, installed)
        if current is None:  # a new posture.yaml only: an operator's file is never changed for a default
            desired = _with_ir_holds(desired, ctx)
        if ctx.home.tenant and "tenant" not in desired:
            desired = {**desired, "tenant": ctx.home.tenant}  # a team's home names its team
        if current is not None and desired == installed:
            return None
        content = CONFIG_HEADER + yaml.safe_dump(desired, sort_keys=False).encode()
        try:
            parse_posture_config(content, path)
        except ConfigError as exc:
            raise StepError(f"the answers give an invalid posture.yaml: {exc}") from exc
        return content

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        content = self._desired(ctx)
        return () if content is None else managed_changes(ctx, ctx.home.posture_file, content, "posture.yaml")

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        apply_managed(ctx, changes)

    def describe(self, ctx: SetupContext) -> str:
        return f"{ctx.home.posture_file} valid (tenant {load_posture_config(ctx.home).config.tenant})"


def planned_config(ctx: SetupContext) -> PostureConfig:
    """posture.yaml as this run leaves it: the installed file, or in check mode the answers applied
    to it (nothing is written in check mode, so later steps plan against what would be)."""
    if ctx.check:
        content = ConfigStep()._desired(ctx)
        if content is not None:
            return parse_posture_config(content, ctx.home.posture_file)[1]
    try:
        return load_posture_config(ctx.home).config
    except ConfigError as exc:
        raise StepError(str(exc)) from exc


class ScopeStep(Step):
    """The operator's scope is imported (validated, 0600, recorded in the ledger). Setup never
    writes a scope itself: without one it installs an example and reports a manual action."""

    id = "scope"
    requires = ("dirs",)

    def _example(self, ctx: SetupContext) -> Path:
        return ctx.home.config_dir / SCOPE_EXAMPLE.name

    def _source_changes(self, ctx: SetupContext, source: Path, installed: str | None, recorded: str | None) -> list:
        content = read_source(ctx.settings, source)
        scope = parse_scope(content, source)
        if ScopeGuard(scope, now=ctx.now).status() is ScopeStatus.EXPIRED:
            raise StepError(f"{source}: scope expired at {scope.valid_until.isoformat()}; get a current one signed off")
        if sha256(content) == installed == recorded:
            return []
        return [Change("import_scope", str(ctx.home.scope_file), f"from {source}, authorised by {scope.authorised_by}")]

    def _installed_changes(self, ctx: SetupContext, installed: str | None, recorded: str | None) -> list:
        help_text = SCOPE_HELP.format(example=self._example(ctx))
        target = str(ctx.home.scope_file)
        if installed is None:
            return [Change("import_scope", target, help_text, manual=True)]
        if installed != recorded:
            return [
                Change(
                    "import_scope",
                    target,
                    "scope.yaml is not the scope recorded in the ledger: re-import it",
                    manual=True,
                )
            ]
        scope = parse_scope(read_limited(ctx.home.scope_file), ctx.home.scope_file)
        if ScopeGuard(scope, now=ctx.now).status() is ScopeStatus.EXPIRED:
            return [
                Change("import_scope", target, f"the scope expired at {scope.valid_until.isoformat()}", manual=True)
            ]
        return []

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        example = SCOPE_EXAMPLE.read_bytes()
        changes = [  # an operator who edited the example in place keeps their edits
            Change(planned.action, str(planned.path), "placeholders only", payload=example)
            for planned in plan_managed(ctx.state, self._example(ctx), example)
            if planned.action in {"create", "update"}
        ]
        current = read_regular(ctx.home.scope_file)
        installed = sha256(current) if current is not None else None
        try:
            recorded = recorded_scope_sha(read_entries(ctx.home.ledger_file))
        except LedgerError as exc:
            raise StepError(f"activity ledger damaged ({exc}): no scope is imported until it is investigated") from exc
        source = ctx.settings.scope_file
        if source is not None:
            changes += self._source_changes(ctx, source, installed, recorded)
        else:
            changes += self._installed_changes(ctx, installed, recorded)
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        from src.posture.service import ServiceContext, scope_import

        apply_managed(ctx, tuple(c for c in changes if c.action in {"create", "update"}))
        for change in changes:
            if change.action == "import_scope" and ctx.settings.scope_file is not None:
                source = ctx.settings.scope_file
                scope_import(ServiceContext(home=ctx.home, now=ctx.now), source, ctx.actor,
                             content=read_source(ctx.settings, source))  # fmt: skip

    def describe(self, ctx: SetupContext) -> str:
        scope = parse_scope(read_limited(ctx.home.scope_file), ctx.home.scope_file)
        return f"active until {scope.valid_until.isoformat()}, authorised by {scope.authorised_by}"


KNOWN_HOSTS_BEGIN = "# BEGIN crowdsentinel-posture setup (managed block: setup rewrites it)"
KNOWN_HOSTS_END = "# END crowdsentinel-posture setup"
KEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)


def _key_fields(fields: list[str], where: str) -> list[str]:
    if len(fields) < 2 or fields[0] not in KEY_TYPES:
        raise StepError(f"{where}: not a supported SSH public key")
    try:
        base64.b64decode(fields[1], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise StepError(f"{where}: key data is not base64") from exc
    return fields[:2]


def _printable_entry(line: str, where: str) -> None:
    """No control character, DEL or C1 anywhere in a known_hosts line (a form feed, which
    str.splitlines takes as a line break, included); the hosts, key type and key, which posture
    keeps, are printable ASCII. A comment (dropped) may hold other text."""
    if any((ord(ch) < 32 and ch != "\t") or 127 <= ord(ch) <= 159 for ch in line):
        raise StepError(f"{where}: characters a known_hosts entry never has")
    fields = line.split()
    kept = fields[:4] if fields and fields[0].startswith("@") else fields[:3]
    if any(not all(" " < ch <= "~" for ch in field) for field in kept):
        raise StepError(f"{where}: characters a known_hosts entry never has")


def _known_hosts_entry(line: str, where: str) -> str:
    _printable_entry(line, where)
    fields = line.split()
    marker = [fields.pop(0)] if fields and fields[0] in {"@cert-authority", "@revoked"} else []
    if len(fields) < 3:
        raise StepError(f"{where}: not a known_hosts entry (hosts, key type, key)")
    return " ".join([*marker, fields[0], *_key_fields(fields[1:], where)])


def known_hosts_body(ctx: SetupContext) -> str | None:
    """Managed known_hosts lines from the answers (a file of entries, or the organisation's host CA)."""
    source = ctx.settings.known_hosts
    if source.source is None or source.path is None:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in str(source.path)):
        raise StepError("the known_hosts source path contains control characters")
    try:
        text = read_source(ctx.settings, source.path).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StepError(f"{source.path}: not UTF-8 text") from exc
    lines = [(n, line.rstrip("\r").strip(" \t")) for n, line in enumerate(text.split("\n"), 1)]  # \n only
    entries = [(n, line) for n, line in lines if line and not line.startswith("#")]
    if source.source == "host_ca":
        if len(entries) != 1:
            raise StepError(f"{source.path}: expected exactly one public key (the host CA)")
        _printable_entry(entries[0][1], f"{source.path} line {entries[0][0]}")
        key = _key_fields(entries[0][1].split(), f"{source.path} line {entries[0][0]}")
        return f"# host CA from {source.path}\n@cert-authority * {' '.join(key)}"
    rendered = [_known_hosts_entry(line, f"{source.path} line {n}") for n, line in entries]
    return "\n".join([f"# from {source.path}", *rendered])


def render_ansible_cfg(ctx: SetupContext) -> bytes:
    forks = load_posture_config(ctx.home).config.executor.ansible_runner.forks
    lines = [
        "# ansible.cfg for posture runs, rendered by `crowdsentinel posture setup`.",
        "# Change behaviour in posture.yaml; setup keeps local edits by writing ansible.cfg.new instead.",
        "# Host-key checking and the SSH options are also forced on every run, whatever this file says.",
        "[defaults]",
        "host_key_checking = True",
        "retry_files_enabled = False",
        "nocolor = True",
        f"local_tmp = {ctx.home.root / 'ansible' / 'tmp'}",
        # Posture's pinned collections first; Ansible's defaults stay after them so inventory
        # plugins the operator installed (cloud inventories, ...) keep working.
        f"collections_path = {collections_path_value(ctx.home)}",
        *([f"forks = {forks}"] if forks else []),
        "",
    ]
    return "\n".join(lines).encode()


class AnsibleConfigStep(Step):
    id = "ansible_config"
    requires = ("dirs", "config")

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = list(managed_changes(ctx, ctx.home.ansible_config, render_ansible_cfg(ctx), "ansible.cfg"))
        body = known_hosts_body(ctx)
        if body is not None:
            path = ctx.home.known_hosts
            try:
                current = (read_regular(path) or b"").decode("utf-8")
            except UnicodeDecodeError as exc:
                raise StepError(f"{path} is not UTF-8 text: setup will not rewrite it (fix it by hand)") from exc
            desired = replace_block(current, KNOWN_HOSTS_BEGIN, KNOWN_HOSTS_END, body)
            if desired != current:
                count = sum(1 for line in body.splitlines() if not line.startswith("#"))
                detail = f"{count} managed entr{'y' if count == 1 else 'ies'}; lines outside the block are kept"
                changes.append(Change("write_known_hosts", str(path), detail, payload=desired.encode()))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        apply_managed(ctx, tuple(c for c in changes if c.action != "write_known_hosts"))
        for change in changes:
            if change.action == "write_known_hosts" and change.payload is not None:
                atomic_write(Path(change.target), change.payload)

    def describe(self, ctx: SetupContext) -> str:
        trust = ctx.settings.known_hosts.source or "unchanged (no known_hosts source in the answers)"
        return f"{ctx.home.ansible_config}; host-key trust: {trust}"
