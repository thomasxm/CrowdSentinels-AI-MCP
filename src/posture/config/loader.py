"""Load and validate posture YAML. Errors name the file and field; they never echo input values."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from src.posture.config.models import PostureConfig, ScopeFile
from src.posture.errors import ConfigError
from src.posture.home import PostureHome

__all__ = [
    "ConfigError",
    "LoadedPostureConfig",
    "load_posture_config",
    "load_scope",
    "parse_posture_config",
    "parse_scope",
    "read_limited",
]

MAX_CONFIG_BYTES = 1024 * 1024  # config files are small; anything bigger is a mistake
ModelT = TypeVar("ModelT", bound=BaseModel)


@dataclass(frozen=True)
class LoadedPostureConfig:
    config: PostureConfig
    source: str  # "file" | "defaults"
    path: Path


def read_limited(path: Path) -> bytes:
    """Read a config file, refusing missing, unreadable, oversized and non-regular files (a
    device, a FIFO or a socket: /dev/zero reports size 0 and never ends, a FIFO blocks). Opened
    without blocking, checked on the open descriptor, and never read past the limit."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: file not found") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read ({exc.strerror})") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise ConfigError(f"{path}: not a regular file")
        with os.fdopen(fd, "rb") as handle:
            content = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read ({exc.strerror})") from exc
    if len(content) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{path}: larger than {MAX_CONFIG_BYTES} bytes")
    return content


def _mapping(content: bytes, origin: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(content.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{origin}: not UTF-8 text") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}, column {mark.column + 1}" if mark else "parse error"
        raise ConfigError(f"{origin}: invalid YAML ({where})") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{origin}: top level must be a mapping")
    return data


def _validate(model: type[ModelT], data: dict[str, Any], origin: Path) -> ModelT:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(part) for part in error['loc']) or '(file)'}: {error['msg']}"
            for error in exc.errors(include_url=False, include_input=False, include_context=False)
        ]
        raise ConfigError(f"{origin}: " + "; ".join(problems)) from exc


def load_posture_config(home: PostureHome) -> LoadedPostureConfig:
    """posture.yaml if present, otherwise the built-in defaults (reported as such by doctor)."""
    path = home.posture_file
    tenant = home.tenant
    if not path.exists():
        return LoadedPostureConfig(config=PostureConfig(tenant=tenant or "default"), source="defaults", path=path)
    config = _validate(PostureConfig, _mapping(read_limited(path), path), path)
    if tenant is not None and config.tenant != tenant:
        raise ConfigError(f"{path}: tenant is {config.tenant!r}, but this is tenant {tenant!r}'s home: "
                          f"set `tenant: {tenant}` (each team's findings, indices and approvals are its own)")  # fmt: skip
    return LoadedPostureConfig(config=config, source="file", path=path)


def parse_posture_config(content: bytes, origin: Path) -> tuple[dict[str, Any], PostureConfig]:
    """The raw mapping (for setup, which edits it) and the validated model."""
    data = _mapping(content, origin)
    return data, _validate(PostureConfig, data, origin)


def parse_scope(content: bytes, origin: Path) -> ScopeFile:
    return _validate(ScopeFile, _mapping(content, origin), origin)


def load_scope(path: Path) -> ScopeFile:
    return parse_scope(read_limited(path), path)
