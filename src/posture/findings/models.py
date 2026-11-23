"""Findings batches, fingerprints and the stored finding.

A *batch* is what one scanner reports for one run: the hosts × layers it covered (and whether
that coverage was complete) plus one *observation* per issue it saw. Scanner parsers emit
batches; `posture findings import` accepts the same format from elsewhere. The store turns
batches into findings with a lifecycle (store.py).

Host-derived and scanner free text (titles, descriptions, package paths) can carry
prompt-injection text: control characters are removed, every string is bounded, and
free text is kept apart under `posture.untrusted` when findings are rendered.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

from src.posture.errors import FindingsError, validation_problems

BATCH_VERSION = 1
LAYERS = (
    "os_packages",  # OS package vulnerabilities (Linux packages, Windows installed software)
    "os_patches",  # missing OS updates / KBs
    "app_dependencies",  # application lockfiles and language packages
    "config",  # benchmark and configuration checks
    "hardening",  # kernel, binary and service hardening
    "local_weakness",  # local privilege-escalation paths
    "integrity",  # modified package files, unknown repos/keys, unexpected accounts
    "active_directory",
    "network",
    "triage",  # triage first: what is there now (keys, admin group members, listening sockets)
)
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
SEVERITY_RANK = {name: rank for rank, name in enumerate(reversed(SEVERITIES))}
ACTIVE_STATES = ("new", "open", "reopened")
EXCEPTED_STATES = ("accepted", "not_affected", "false_positive")  # while an approved exception is in force
STATES = (*ACTIVE_STATES, "fixed", *EXCEPTED_STATES)
Layer = Literal[
    "os_packages",
    "os_patches",
    "app_dependencies",
    "config",
    "hardening",
    "local_weakness",
    "integrity",
    "active_directory",
    "network",
    "triage",
]
Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,255}")
_HOST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:{}-]{0,253}")
_SCANNER = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def _clean(value: str) -> str:
    """Drop control, format, line/paragraph-separator, surrogate and private-use characters
    (terminal escapes, bidi overrides); trim."""
    return "".join(ch for ch in value if unicodedata.category(ch) not in _DROPPED).strip()


_DROPPED = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


def clean_text(value: str) -> str:
    """What the store keeps of a text value (see _clean): converters group by it, so two values
    the store would store alike are one finding there too."""
    return _clean(value)


def _non_empty(value: str) -> str:
    if not value:
        raise ValueError("must not be empty")
    return value


def _matching(pattern: re.Pattern[str], what: str):
    def check(value: str) -> str:
        if not pattern.fullmatch(value):
            raise ValueError(f"invalid {what}")
        return value

    return check


Text = Annotated[str, AfterValidator(_clean)]
Identifier = Annotated[str, AfterValidator(_matching(_ID, "identifier"))]
# Host ids are case-insensitive (Windows GUIDs, agent ids arrive in either case): stored lower-case.
HostId = Annotated[str, AfterValidator(_matching(_HOST_ID, "host id")), AfterValidator(str.lower)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Scanner(_Strict):
    name: Annotated[str, AfterValidator(_matching(_SCANNER, "scanner name"))]
    version: Annotated[str, AfterValidator(_matching(_ID, "scanner version"))]


class Coverage(_Strict):
    """One host × layer the scanner examined. `complete` = everything in the layer was examined,
    so a previously reported issue that is now absent is fixed (partial scans never fix)."""

    host_id: HostId
    host_name: Text = Field(default="", max_length=253)
    layer: Layer
    complete: bool


class Vulnerability(_Strict):
    id: Identifier
    severity: Severity = "unknown"
    score_base: float | None = Field(default=None, ge=0, le=10)
    score_version: Text | None = Field(default=None, max_length=16)
    classification: Text | None = Field(default=None, max_length=32)
    reference: Text | None = Field(default=None, max_length=2048)
    description: Text | None = Field(default=None, max_length=4000)


class Rule(_Strict):
    id: Annotated[Text, AfterValidator(_matching(re.compile(r"\S{1,512}"), "rule id"))]
    name: Text | None = Field(default=None, max_length=512)
    ruleset: Text | None = Field(default=None, max_length=256)
    reference: Text | None = Field(default=None, max_length=2048)
    severity: Severity = "unknown"


class Package(_Strict):
    name: Annotated[Text, Field(max_length=256), AfterValidator(_non_empty)]
    version: Text = Field(default="", max_length=256)
    path: Text | None = Field(default=None, max_length=1024)
    type: Text | None = Field(default=None, max_length=32)


FixState = Literal["fixed", "not_fixed", "will_not_fix", "deferred", "end_of_life", "unknown"]


class Fix(_Strict):
    available: bool
    version: Text | None = Field(default=None, max_length=256)
    state: FixState | None = None  # the vendor's status: will_not_fix is not "no fix yet"


class Observation(_Strict):
    """One issue on one host as one scanner saw it. Exactly one of `vulnerability` / `rule`."""

    host_id: HostId
    layer: Layer
    vulnerability: Vulnerability | None = None
    rule: Rule | None = None
    package: Package | None = None
    fix: Fix | None = None
    title: Text | None = Field(default=None, max_length=300)
    # the reporting tool's own advice on fixing it (Lynis's solution, a Nuclei template's
    # remediation): text a person reads, never run; kept under `posture.untrusted`
    advice: Text | None = Field(default=None, max_length=600)
    control_refs: tuple[Annotated[Text, Field(max_length=128)], ...] = Field(default=(), max_length=64)
    confidence: Literal["high", "medium", "low"] = "medium"

    @model_validator(mode="after")
    def _one_kind(self) -> Observation:
        if (self.vulnerability is None) == (self.rule is None):
            raise ValueError("an observation has exactly one of vulnerability or rule")
        return self

    @property
    def kind(self) -> str:
        return "vulnerability" if self.vulnerability else "configuration"

    @property
    def issue_id(self) -> str:
        return self.vulnerability.id if self.vulnerability else self.rule.id  # type: ignore[union-attr]

    @property
    def severity(self) -> str:
        return (self.vulnerability or self.rule).severity  # type: ignore[union-attr]


class Batch(_Strict):
    batch_version: Literal[1]
    run_id: Annotated[str, AfterValidator(_matching(_RUN_ID, "run id"))]
    scanner: Scanner
    observed_at: AwareDatetime  # when the scanner sampled the hosts (no later than now + clock skew)
    coverage: tuple[Coverage, ...] = Field(min_length=1, max_length=100_000)
    findings: tuple[Observation, ...] = Field(default=(), max_length=1_000_000)

    @model_validator(mode="after")
    def _sane_time(self) -> Batch:
        if not 2000 <= self.observed_at.year <= 9998:
            raise ValueError("observed_at is outside 2000-9998")
        return self

    @model_validator(mode="after")
    def _covered(self) -> Batch:
        covered = {(c.host_id, c.layer) for c in self.coverage}
        if len(covered) != len(self.coverage):
            raise ValueError("coverage lists the same host and layer twice")
        stray = sorted({(o.host_id, o.layer) for o in self.findings} - covered)
        if stray:
            raise ValueError(f"findings for host/layer not in coverage: {stray[:5]}")
        return self


def _norm(value: str | None) -> str:
    return (value or "").strip()


def fingerprint(tenant: str, observation: Observation) -> str:
    """sha256(tenant | host.id | layer | kind | check_id or vulnerability.id | package.name |
    package.version | path) (plus the kind so a check id can never collide with an
    advisory id), as a JSON array so no field can bleed into the next. Host ids and vulnerability
    ids are case-insensitive; rule ids and packages are not."""
    package = observation.package
    issue = observation.issue_id.upper() if observation.vulnerability else observation.issue_id
    parts = [
        tenant,
        observation.host_id.lower(),
        observation.layer,
        observation.kind,
        issue,
        _norm(package.name if package else None),
        _norm(package.version if package else None),
        _norm(package.path if package else None),
    ]
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


MAX_BATCH_BYTES = 256 * 1024 * 1024


def parse_batch(content: bytes, origin: str) -> Batch:
    """Validate a batch. Errors name the field, never echo values (they can be host-derived)."""
    if len(content) > MAX_BATCH_BYTES:
        raise FindingsError(f"{origin}: batch larger than {MAX_BATCH_BYTES} bytes")
    try:
        data = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FindingsError(f"{origin}: not a JSON findings batch") from exc
    try:
        return Batch.model_validate(data)
    except ValidationError as exc:
        raise FindingsError(f"{origin}: invalid findings batch: {validation_problems(exc)}") from exc
