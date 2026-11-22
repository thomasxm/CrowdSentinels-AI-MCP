"""The answers file (`setup.answers.yaml`) and how desired state is resolved.

Precedence: command-line flags > environment > answers file > values already installed >
documented defaults. "Values already installed" is handled by the steps themselves: an answer left
out (or null) never resets something the operator already configured.

Unknown keys are errors, so a typo never silently drops an answer. Keys for features a later
phase adds (upstreams, the Elasticsearch store, data feeds, service units, ...) are refused until
then rather than accepted and ignored. Secrets have no place in this file: there is no key that
could hold one.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from src.posture.config.loader import read_limited
from src.posture.errors import ConfigError, validation_problems
from src.posture.home import DEFAULT_TENANT, ENV_HOME, ENV_TENANT, PostureHome
from src.posture.setup.layout import SystemLayout

MCP_CLIENTS = ("claude-code", "claude-desktop", "none")
DEFAULT_MCP_CLIENTS = ("claude-code",)
_TOOL_ID = r"^[a-z0-9][a-z0-9-]{0,40}$"
_USER_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
MAX_ANSWERS_BYTES = 1024 * 1024


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class InstallAnswers(_Strict):
    mode: Literal["user", "system"] | None = None
    operators: tuple[str, ...] | None = None  # system mode: users added to the operators group

    @model_validator(mode="after")
    def _user_names(self) -> InstallAnswers:
        if self.operators and not all(_USER_NAME.fullmatch(name) for name in self.operators):
            raise ValueError("operators must be local user names")
        return self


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


class StoreAnswers(_Strict):
    """posture.yaml `stores.elasticsearch`, plus the admin key setup uses once and never copies."""

    enabled: bool | None = None
    hosts: tuple[str, ...] | None = None
    hosts_env: str | None = None
    ca_cert: str | None = None
    writer_api_key_file: str | None = None  # the runtime key; it stays where the operator put it
    admin_api_key_file: str | None = None  # templates, ILM and roles; read by setup only
    index_prefix: str | None = None
    retention_findings_days: int | None = None


class ServiceAuthAnswers(_Strict):
    issuer: str | None = None
    audience: str | None = None
    jwks_uri: str | None = None
    public_key_file: str | None = None
    max_token_lifetime_hours: int | None = None


class ServiceAnswers(_Strict):
    """posture.yaml `service`: stdio (default) or streamable-http with JWT auth (setup/steps/service.py)."""

    transport: Literal["stdio", "streamable-http"] | None = None
    host: str | None = None
    port: int | None = None
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    auth: ServiceAuthAnswers = Field(default_factory=ServiceAuthAnswers)


class EeAnswers(_Strict):
    """posture.yaml `executor.ansible_runner.ee` (src/posture/ee.py)."""

    mode: Literal["auto", "on", "off"] | None = None
    runtime: Literal["auto", "podman", "docker"] | None = None
    network: Literal["bridge", "host"] | None = None


class ScheduleAnswers(_Strict):
    """posture.yaml `schedule` (setup/steps/timers.py): off | daily | weekly | OnCalendar."""

    feeds: str | None = None
    sbom_rematch: str | None = None


class PostureAnswers(_Strict):
    home: str | None = None
    scope_file: str | None = None
    inventory_sources: tuple[str, ...] | None = None
    remediation_enabled: bool | None = None
    ssh: SshAnswers = Field(default_factory=SshAnswers)
    tools: ToolsAnswers = Field(default_factory=ToolsAnswers)
    store: StoreAnswers = Field(default_factory=StoreAnswers)
    service: ServiceAnswers = Field(default_factory=ServiceAnswers)
    ee: EeAnswers = Field(default_factory=EeAnswers)
    schedule: ScheduleAnswers = Field(default_factory=ScheduleAnswers)
    mcp_clients: tuple[Literal["claude-code", "claude-desktop", "none"], ...] | None = None
    # upstream MCP servers behind posture's gateway: [{name, preset, allow: [tools]}] (posture.yaml `upstreams`)
    upstreams: tuple[dict[str, Any], ...] | None = None


class NetworkAnswers(_Strict):
    ca_bundle: str | None = None  # extra CA bundle for TLS-intercepting proxies and internal mirrors


class Answers(_Strict):
    setup_version: Literal[1]
    install: InstallAnswers = Field(default_factory=InstallAnswers)
    posture: PostureAnswers = Field(default_factory=PostureAnswers)
    network: NetworkAnswers = Field(default_factory=NetworkAnswers)


def load_answers(path: Path, content: bytes | None = None) -> Answers:
    """Parse an answers file (`content` given when it came from stdin, named `path` in errors)."""
    if content is None:
        content = read_limited(path)
    elif len(content) > MAX_ANSWERS_BYTES:
        raise ConfigError(f"{path}: larger than {MAX_ANSWERS_BYTES} bytes")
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

    mode: Literal["user", "system"]
    home: PostureHome
    user_home: Path
    claude_config_dir: Path  # Claude Code keeps user-scope MCP servers in <this>/.claude.json
    scope_file: Path | None
    config_overrides: tuple[tuple[tuple[str, ...], Any], ...]  # posture.yaml key path -> value
    known_hosts: KnownHostsSource
    bundled_tools: Literal["all"] | tuple[str, ...]
    mcp_clients: tuple[str, ...]
    purge: bool = False  # uninstall only: also remove <home>
    layout: SystemLayout = field(default_factory=SystemLayout)  # system mode only
    operators: tuple[str, ...] = ()  # system mode: members of the operators group
    store_admin_key_file: Path | None = None  # Elasticsearch admin key: setup reads it, nothing stores it
    # files setup imports, as a person signed them (src/posture/gated.py): read instead of the path
    pinned: tuple[tuple[Path, bytes], ...] = ()
    bundle: Path | None = None  # setup --bundle: a verified offline bundle (its wheels and mirror/)


def read_source(settings: Settings, path: Path) -> bytes:
    """A file setup imports (the scope, known_hosts or the host CA): the signed copy when the run
    came through the approval gate, else the file."""
    for pinned_path, content in settings.pinned:
        if pinned_path == path:
            return content
    return read_limited(path)


def _path(raw: str | None, base: Path) -> Path | None:
    if raw is None:
        return None
    if _other_home(raw):  # as posture.yaml's path settings
        raise ConfigError(f"{raw}: ~name/ is not supported: write the path out, or use ~/")
    try:
        path = Path(raw).expanduser()
    except RuntimeError:  # ~/ with no home directory (HOME unset, the uid not in passwd)
        raise ConfigError(f"{raw}: no home directory to expand ~ in: write the path out") from None
    return path if path.is_absolute() else base / path


def _other_home(raw: str) -> bool:
    """`~name/...` in any spelling pathlib reads it as (`./~name/x` too: it drops the leading `./`)."""
    first = Path(raw).parts[:1]
    return bool(first) and first[0].startswith("~") and first[0] != "~"


def _overrides(answers: Answers, base: Path) -> tuple[tuple[tuple[str, ...], Any], ...]:
    posture = answers.posture
    wanted: list[tuple[tuple[str, ...], Any]] = []
    if posture.inventory_sources is not None:
        wanted.append((("inventory", "sources"), tuple(str(_path(s, base)) for s in posture.inventory_sources)))
    if posture.remediation_enabled is not None:
        wanted.append((("remediation", "enabled"), posture.remediation_enabled))
    if posture.upstreams is not None:
        wanted.append((("upstreams",), [dict(u) for u in posture.upstreams]))  # checked as posture.yaml is
    if posture.tools.mirror is not None:
        wanted.append((("tool_store", "mirror"), posture.tools.mirror))
    if answers.network.ca_bundle is not None:
        bundle = str(_path(answers.network.ca_bundle, base))
        wanted.append((("tool_store", "ca_bundle"), bundle))
        wanted.append((("data_sources", "feeds", "ca_bundle"), bundle))
    wanted += [(("schedule", key), value) for key, value in posture.schedule.model_dump().items() if value is not None]
    ee = tuple(
        (("executor", "ansible_runner", "ee", key), value)
        for key, value in posture.ee.model_dump().items()
        if value is not None
    )
    return tuple(wanted) + _store_overrides(posture.store, base) + _service_overrides(posture.service, base) + ee


def _service_overrides(service: ServiceAnswers, base: Path) -> tuple[tuple[tuple[str, ...], Any], ...]:
    auth = service.auth
    values: list[tuple[tuple[str, ...], Any]] = [
        (("service", "transport"), service.transport),
        (("service", "host"), service.host),
        (("service", "port"), service.port),
        (("service", "auth", "issuer"), auth.issuer),
        (("service", "auth", "audience"), auth.audience),
        (("service", "auth", "jwks_uri"), auth.jwks_uri),
        (("service", "auth", "max_token_lifetime_hours"), auth.max_token_lifetime_hours),
    ]
    files = (
        (("service", "tls_cert_file"), service.tls_cert_file),
        (("service", "tls_key_file"), service.tls_key_file),
        (("service", "auth", "public_key_file"), auth.public_key_file),
    )
    values += [(key, str(_path(raw, base)) if raw is not None else None) for key, raw in files]
    return tuple((key, value) for key, value in values if value is not None)


def _store_overrides(store: StoreAnswers, base: Path) -> tuple[tuple[tuple[str, ...], Any], ...]:
    prefix = ("stores", "elasticsearch")
    values: list[tuple[tuple[str, ...], Any]] = [
        ((*prefix, "enabled"), store.enabled),
        ((*prefix, "hosts"), store.hosts),
        ((*prefix, "hosts_env"), store.hosts_env),
        ((*prefix, "index_prefix"), store.index_prefix),
        ((*prefix, "retention", "findings_days"), store.retention_findings_days),
    ]
    for key, raw in (("ca_cert", store.ca_cert), ("api_key_file", store.writer_api_key_file)):
        values.append(((*prefix, key), str(_path(raw, base)) if raw is not None else None))
    return tuple((key, value) for key, value in values if value is not None)


def _home(answers: Answers, base: Path, env: Mapping[str, str], user_home: Path) -> PostureHome:
    """The home setup works on: as every other command resolves it (resolve_home), so `posture
    --tenant NAME setup` sets up, uninstalls or purges that team's home and never the controller's."""
    from src.posture.home import resolve_home

    from_answers = _path(answers.posture.home, base)
    root = env.get(ENV_HOME, "").strip() or str(from_answers or user_home / ".crowdsentinel" / "posture")
    return resolve_home({**env, ENV_HOME: str(Path(root).expanduser())})


def resolve_settings(
    answers: Answers | None,
    *,
    answers_dir: Path | None = None,
    mode_flag: str | None = None,
    env: Mapping[str, str] | None = None,
    purge: bool = False,
    layout: SystemLayout | None = None,
) -> Settings:
    source = os.environ if env is None else env
    answers = answers or Answers(setup_version=1)
    user_home = Path(source.get("HOME") or Path.home())
    base = answers_dir or Path.cwd()
    mode = mode_flag or answers.install.mode or "user"
    layout = layout or SystemLayout()
    home = _home(answers, base, source, user_home)
    if mode == "system":
        if source.get(ENV_HOME) or answers.posture.home:
            raise ConfigError(f"system mode keeps posture data in {layout.home}; do not set the posture home")
        if home.tenant or source.get(ENV_TENANT, "").strip() not in ("", DEFAULT_TENANT):
            raise ConfigError(
                "system mode serves one home: install each team in user mode (posture --tenant NAME setup)"
            )
        home = PostureHome(layout.home)
    known = answers.posture.ssh.known_hosts
    known_path = known.host_ca_pubkey_file if known.source == "host_ca" else known.file
    return Settings(
        mode="system" if mode == "system" else "user",
        home=home,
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
        layout=layout,
        operators=answers.install.operators or (),
        store_admin_key_file=_path(answers.posture.store.admin_api_key_file, base),
    )


def _delegated_store(overrides: dict[tuple[str, ...], Any], admin: Path | None) -> dict[str, Any]:
    names = {
        "enabled": "enabled",
        "hosts": "hosts",
        "hosts_env": "hosts_env",
        "ca_cert": "ca_cert",
        "api_key_file": "writer_api_key_file",
        "index_prefix": "index_prefix",
    }
    store: dict[str, Any] = {
        answer: list(value) if isinstance(value, tuple) else value
        for key, answer in names.items()
        if (value := overrides.get(("stores", "elasticsearch", key))) is not None
    }
    retention = overrides.get(("stores", "elasticsearch", "retention", "findings_days"))
    if retention is not None:
        store["retention_findings_days"] = retention
    if admin is not None:  # a path: the service account reads the file (the operator lends it once)
        store["admin_api_key_file"] = str(admin)
    return store


def _delegated_service(overrides: dict[tuple[str, ...], Any]) -> dict[str, Any]:
    service: dict[str, Any] = {}
    for key, value in overrides.items():
        if key[0] != "service":
            continue
        target = service.setdefault("auth", {}) if key[1] == "auth" else service
        target[key[-1]] = value
    return service


def delegated_answers(settings: Settings) -> str:
    """The answers for the home's steps, run as the service account in system mode. Every path is
    absolute; MCP clients are left to each operator; nothing here can hold a secret."""
    overrides = dict(settings.config_overrides)
    tools: dict[str, Any] = {"bundled": "all" if settings.bundled_tools == "all" else list(settings.bundled_tools)}
    if ("tool_store", "mirror") in overrides:
        tools["mirror"] = overrides[("tool_store", "mirror")]
    posture: dict[str, Any] = {"mcp_clients": ["none"], "tools": tools}
    if settings.scope_file is not None:
        posture["scope_file"] = str(settings.scope_file)
    store = _delegated_store(overrides, settings.store_admin_key_file)
    if store:
        posture["store"] = store
    service = _delegated_service(overrides)
    if service:
        posture["service"] = service
    ee = {key[-1]: value for key, value in overrides.items() if key[:3] == ("executor", "ansible_runner", "ee")}
    if ee:
        posture["ee"] = ee
    if ("inventory", "sources") in overrides:
        posture["inventory_sources"] = list(overrides[("inventory", "sources")])
    if ("remediation", "enabled") in overrides:
        posture["remediation_enabled"] = overrides[("remediation", "enabled")]
    known = settings.known_hosts
    if known.source is not None and known.path is not None:
        key = "host_ca_pubkey_file" if known.source == "host_ca" else "file"
        posture["ssh"] = {"known_hosts": {"source": known.source, key: str(known.path)}}
    data: dict[str, Any] = {"setup_version": 1, "install": {"mode": "user"}, "posture": posture}
    if ("tool_store", "ca_bundle") in overrides:
        data["network"] = {"ca_bundle": overrides[("tool_store", "ca_bundle")]}
    return yaml.safe_dump(data, sort_keys=False)
