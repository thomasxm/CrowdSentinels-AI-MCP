"""The answers file (`setup.answers.yaml`, plan §17.4) and how desired state is resolved (§17.3).

Precedence: command-line flags > environment > answers file > values already installed >
documented defaults. "Values already installed" is handled by the steps themselves: an answer left
out (or null) never resets something the operator already configured.

Unknown keys are errors, so a typo never silently drops an answer. Keys for features a later
phase adds (upstreams, the Elasticsearch store, data feeds, system mode, ...) are refused until
then rather than accepted and ignored. Secrets have no place in this file: there is no key that
could hold one.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from src.posture.config.loader import read_limited
from src.posture.errors import ConfigError, validation_problems
from src.posture.home import ENV_HOME, PostureHome

MCP_CLIENTS = ("claude-code", "claude-desktop", "none")
DEFAULT_MCP_CLIENTS = ("claude-code",)
_TOOL_ID = r"^[a-z0-9][a-z0-9-]{0,40}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class InstallAnswers(_Strict):
    mode: Literal["user", "system"] | None = None


class KnownHostsAnswers(_Strict):
    source: Literal["file", "host_ca"] | None = None
    file: str | None = None
    host_ca_pubkey_file: str | None = None

    @model_validator(mode="after")
    def _source_has_its_input(self) -> KnownHostsAnswers:
        if self.source == "host_ca" and not self.host_ca_pubkey_file:
            raise ValueError("source host_ca needs host_ca_pubkey_file")
        if self.source == "file" and not self.file:
            raise ValueError("source file needs file (the known_hosts entries to trust)")
        return self


class SshAnswers(_Strict):
    known_hosts: KnownHostsAnswers = Field(default_factory=KnownHostsAnswers)


class ToolsAnswers(_Strict):
    bundled: Literal["all"] | tuple[str, ...] | None = None
    mirror: str | None = None  # base URL of an internal mirror of the pinned artefacts

    @model_validator(mode="after")
    def _tool_ids(self) -> ToolsAnswers:
        if isinstance(self.bundled, tuple) and not all(re.fullmatch(_TOOL_ID, tool) for tool in self.bundled):
            raise ValueError("bundled must be 'all' or a list of tool ids from the lockfile")
        return self


class PostureAnswers(_Strict):
    home: str | None = None
    scope_file: str | None = None
    inventory_sources: tuple[str, ...] | None = None
    remediation_enabled: bool | None = None
    ssh: SshAnswers = Field(default_factory=SshAnswers)
    tools: ToolsAnswers = Field(default_factory=ToolsAnswers)
    mcp_clients: tuple[Literal["claude-code", "claude-desktop", "none"], ...] | None = None


class NetworkAnswers(_Strict):
    ca_bundle: str | None = None  # extra CA bundle for TLS-intercepting proxies and internal mirrors


class Answers(_Strict):
    setup_version: Literal[1]
    install: InstallAnswers = Field(default_factory=InstallAnswers)
    posture: PostureAnswers = Field(default_factory=PostureAnswers)
    network: NetworkAnswers = Field(default_factory=NetworkAnswers)


def load_answers(path: Path) -> Answers:
    content = read_limited(path)
    try:
        data = yaml.safe_load(content.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path}: not valid YAML") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    try:
        return Answers.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path}: {validation_problems(exc)}") from exc


@dataclass(frozen=True)
class KnownHostsSource:
    source: Literal["file", "host_ca"] | None
    path: Path | None  # the known_hosts file or the host CA public key


@dataclass(frozen=True)
class Settings:
    """Desired state for one setup run, after precedence is applied."""

    mode: Literal["user"]
    home: PostureHome
    user_home: Path
    claude_config_dir: Path  # Claude Code keeps user-scope MCP servers in <this>/.claude.json
    scope_file: Path | None
    config_overrides: tuple[tuple[tuple[str, ...], Any], ...]  # posture.yaml key path -> value
    known_hosts: KnownHostsSource
    bundled_tools: Literal["all"] | tuple[str, ...]
    mcp_clients: tuple[str, ...]
    purge: bool = False  # uninstall only: also remove <home>


def _path(raw: str | None, base: Path) -> Path | None:
    if raw is None:
        return None
    path = Path(raw).expanduser()
    return path if path.is_absolute() else base / path


def _overrides(answers: Answers, base: Path) -> tuple[tuple[tuple[str, ...], Any], ...]:
    posture, wanted = answers.posture, []
    if posture.inventory_sources is not None:
        wanted.append((("inventory", "sources"), tuple(str(_path(s, base)) for s in posture.inventory_sources)))
    if posture.remediation_enabled is not None:
        wanted.append((("remediation", "enabled"), posture.remediation_enabled))
    if posture.tools.mirror is not None:
        wanted.append((("tool_store", "mirror"), posture.tools.mirror))
    if answers.network.ca_bundle is not None:
        wanted.append((("tool_store", "ca_bundle"), str(_path(answers.network.ca_bundle, base))))
    return tuple(wanted)


def _home(answers: Answers, base: Path, env: Mapping[str, str], user_home: Path) -> PostureHome:
    from_env = env.get(ENV_HOME, "").strip()
    if from_env:
        return PostureHome(Path(from_env).expanduser().absolute())
    from_answers = _path(answers.posture.home, base)
    return PostureHome((from_answers or user_home / ".crowdsentinel" / "posture").absolute())


def resolve_settings(
    answers: Answers | None,
    *,
    answers_dir: Path | None = None,
    mode_flag: str | None = None,
    env: Mapping[str, str] | None = None,
    purge: bool = False,
) -> Settings:
    source = os.environ if env is None else env
    answers = answers or Answers(setup_version=1)
    user_home = Path(source.get("HOME") or Path.home())
    base = answers_dir or Path.cwd()
    mode = mode_flag or answers.install.mode or "user"
    if mode != "user":
        raise ConfigError(
            "system mode (service account and systemd units) is not available in this release; use --mode user"
        )
    known = answers.posture.ssh.known_hosts
    known_path = known.host_ca_pubkey_file if known.source == "host_ca" else known.file
    return Settings(
        mode="user",
        home=_home(answers, base, source, user_home),
        user_home=user_home,
        claude_config_dir=Path(source["CLAUDE_CONFIG_DIR"]).expanduser()
        if source.get("CLAUDE_CONFIG_DIR")
        else user_home,
        scope_file=_path(answers.posture.scope_file, base),
        config_overrides=_overrides(answers, base),
        known_hosts=KnownHostsSource(
            source=known.source or ("file" if known.file else None), path=_path(known_path, base)
        ),
        bundled_tools=answers.posture.tools.bundled or "all",
        mcp_clients=answers.posture.mcp_clients or DEFAULT_MCP_CLIENTS,
        purge=purge,
    )
