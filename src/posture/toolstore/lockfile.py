"""The packaged lockfile: every tool posture installs, pinned to exact upstream
artefacts by SHA-256. It is generated from upstream checksum files by
scripts/posture/update_lock.py and changes only through review. Signature verification of the
checksum files (Sigstore bundles are recorded under `provenance`) is future work.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from src.posture.errors import ConfigError

PACKAGED_LOCKFILE = Path(__file__).resolve().parent.parent / "setup" / "lock.yaml"
PLATFORMS = ("linux-x86_64", "linux-aarch64")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TOOL_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
_BINARY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,40}")
_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}")
RESERVED_NAMES = frozenset({"current", "manifest.json"})  # names the store itself uses


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _https(value: str | None) -> str | None:
    if value is None:
        return None
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"lockfile URLs must be https: {value!r}")
    if parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError(f"lockfile URLs carry no query, fragment or credentials: {value!r}")
    return value


def _not_reserved(value: str, what: str) -> str:
    if value in RESERVED_NAMES or value.endswith(".part"):
        raise ValueError(f"{what} {value!r} is reserved by the tool store")
    return value


class Artifact(_Strict):
    url: str
    sha256: str
    format: Literal["tar.gz", "zip", "binary"]
    member: str | None = None  # the binary's path inside an archive

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        _https(value)
        filename = value.rsplit("/", 1)[-1]
        if not _FILENAME.fullmatch(filename) or filename in RESERVED_NAMES:
            raise ValueError(f"artefact URL must end in a plain file name: {value!r}")
        return value

    @field_validator("sha256")
    @classmethod
    def _digest(cls, value: str) -> str:
        if not _SHA256.fullmatch(value):
            raise ValueError("sha256 must be 64 lower-case hex digits")
        return value

    @model_validator(mode="after")
    def _member(self) -> Artifact:
        if self.format == "binary":
            return self
        if not self.member:
            raise ValueError("archives need `member`: the binary's path inside the archive")
        path = PurePosixPath(self.member)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("member must be a relative path inside the archive")
        return self

    @property
    def filename(self) -> str:
        return self.url.rsplit("/", 1)[-1]


class Provenance(_Strict):
    checksums_url: str
    signature_bundle_url: str | None = None

    @field_validator("checksums_url", "signature_bundle_url")
    @classmethod
    def _urls(cls, value: str | None) -> str | None:
        return _https(value)


class Tool(_Strict):
    version: str
    license: str
    distribution: Literal["bundled", "byo"]
    binary: str
    provenance: Provenance
    artifacts: dict[str, Artifact]

    @field_validator("version")
    @classmethod
    def _version(cls, value: str) -> str:
        if not _VERSION.fullmatch(value):
            raise ValueError(f"invalid version {value!r}")
        return _not_reserved(value, "version")

    @field_validator("binary")
    @classmethod
    def _binary(cls, value: str) -> str:
        if not _BINARY.fullmatch(value):
            raise ValueError(f"invalid binary name {value!r}")
        return _not_reserved(value, "binary name")

    @field_validator("artifacts")
    @classmethod
    def _platforms(cls, value: dict[str, Artifact]) -> dict[str, Artifact]:
        unknown = set(value) - set(PLATFORMS)
        if unknown:
            raise ValueError(f"unknown platforms {sorted(unknown)} (known: {list(PLATFORMS)})")
        return value


_COLLECTION = re.compile(r"[a-z0-9_]{1,64}\.[a-z0-9_]{1,64}")


class Collection(_Strict):
    """An Ansible collection pinned to one Galaxy artefact. `manifest_sha256` is the digest of the
    MANIFEST.json inside that artefact: it anchors the per-file checksums of the installed copy."""

    version: str
    license: str
    url: str
    sha256: str
    manifest_sha256: str
    requires_ansible: str | None = None

    @field_validator("version")
    @classmethod
    def _version(cls, value: str) -> str:
        if not _VERSION.fullmatch(value):
            raise ValueError(f"invalid version {value!r}")
        return value

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        _https(value)
        if not value.endswith(".tar.gz") or not _FILENAME.fullmatch(value.rsplit("/", 1)[-1]):
            raise ValueError(f"collection URL must end in a plain .tar.gz file name: {value!r}")
        return value

    @field_validator("sha256", "manifest_sha256")
    @classmethod
    def _digest(cls, value: str) -> str:
        if not _SHA256.fullmatch(value):
            raise ValueError("digests must be 64 lower-case hex digits")
        return value

    @property
    def filename(self) -> str:
        return self.url.rsplit("/", 1)[-1]


class ExecutionEnvironment(_Strict):
    """The execution environment's base image, pinned by digest. The tag is
    documentation only: images are always pulled and checked by digest, never by tag."""

    base_image: str = Field(pattern=r"^[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+$")
    base_tag: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    base_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    python: str = Field(pattern=r"^3\.[0-9]{1,2}$")  # the requirements are resolved for this Python

    @property
    def reference(self) -> str:
        return f"{self.base_image}@{self.base_digest}"


class ContentPack(_Strict):
    """A pinned archive posture installs as a directory (scanner templates, a scanner written in a
    scripting language): src/posture/toolstore/content.py. `pinned`: `upstream-checksums` when
    the project publishes a checksum for it (checked when the lockfile is generated), otherwise
    `lock-time` (the digest the maintainer's generator computed; every install must match it)."""

    version: str = Field(pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$")  # never "." or "..": it is a path part
    license: str
    url: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    format: Literal["tar.gz", "tar.bz2", "zip"] = "tar.gz"
    # the archive's top-level directory; a zip may have none (a release zip of loose files)
    root: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    pinned: Literal["upstream-checksums", "lock-time"]
    checksums_url: str | None = None
    # a zip too large to unpack whole (benchmark content: 2 GB unpacked) is kept as its verified
    # archive and read one member at a time, only members matching this pattern (fnmatch, below root)
    members: str | None = Field(default=None, pattern=r"^[A-Za-z0-9*][A-Za-z0-9._*-]{0,127}$")
    max_bytes: int | None = Field(default=None, ge=1, le=512 << 20)  # the archive's size cap, when not 64 MiB

    @model_validator(mode="after")
    def _rooted_tarball(self) -> ContentPack:
        if self.format in ("tar.gz", "tar.bz2") and self.root is None:
            raise ValueError("a tarball content pack names its top-level directory (root)")
        if self.members is not None and self.format != "zip":
            raise ValueError("only a zip content pack is read member by member")
        return self

    @field_validator("url", "checksums_url")
    @classmethod
    def _https_url(cls, value: str | None) -> str | None:
        if value is not None:
            _https(value)
            if not _FILENAME.fullmatch(value.rsplit("/", 1)[-1]):
                raise ValueError(f"content URLs must end in a plain file name: {value!r}")
        return value

    @property
    def filename(self) -> str:
        return self.url.rsplit("/", 1)[-1]


class Lockfile(_Strict):
    lock_version: Literal[1]
    tools: dict[str, Tool]
    collections: dict[str, Collection] = Field(default_factory=dict)
    ee: ExecutionEnvironment | None = None
    content: dict[str, ContentPack] = Field(default_factory=dict)

    @field_validator("content")
    @classmethod
    def _content_ids(cls, value: dict[str, ContentPack]) -> dict[str, ContentPack]:
        bad = [content_id for content_id in value if not _TOOL_ID.fullmatch(content_id)]
        if bad:
            raise ValueError(f"invalid content ids {bad}")
        return value

    @field_validator("collections")
    @classmethod
    def _collection_names(cls, value: dict[str, Collection]) -> dict[str, Collection]:
        bad = [name for name in value if not _COLLECTION.fullmatch(name)]
        if bad:
            raise ValueError(f"invalid collection names {bad} (namespace.name)")
        return value

    @field_validator("tools")
    @classmethod
    def _tool_ids(cls, value: dict[str, Tool]) -> dict[str, Tool]:
        bad = [tool_id for tool_id in value if not _TOOL_ID.fullmatch(tool_id) or tool_id in RESERVED_NAMES]
        if bad:
            raise ValueError(f"invalid tool ids {bad}")
        return value


def load_lockfile(path: Path | None = None, *, text: str | None = None) -> Lockfile:
    """The packaged lockfile, or `path`/`text` (tests). ConfigError if unreadable or invalid."""
    origin = path or PACKAGED_LOCKFILE
    try:
        data = yaml.safe_load(text if text is not None else origin.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"{origin}: cannot read lockfile ({exc})") from exc
    try:
        return Lockfile.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors(include_url=False, include_input=False, include_context=False)
        )
        raise ConfigError(f"{origin}: invalid lockfile: {problems}") from exc
