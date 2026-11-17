"""IR -> posture handoff: the contract between the IR toolset (writer) and posture (reader).

An investigation asks posture to look at some of the organisation's own hosts, and says what to
look for: "is ws-042 exposed to CVE-2024-3094; what does posture know about these hosts?".
Posture imports the file (`posture handoff import`), matches the hosts to its inventory inside
its own scope (a handoff never widens the scope; held hosts still need their acknowledgement),
and answers with a report IR can read back.

Raw IoCs (attacker addresses, hashes, domains) are not part of the contract. Only the hosts IR
wants examined, and hints: CVE ids, ATT&CK technique ids, package names.

File format (JSON, UTF-8):

    {"handoff_version": 1,
     "investigation_id": "INV-2026-0042",
     "created_at": "2026-11-17T21:00:00+00:00", "created_by": "analyst@soc",
     "hosts": [{"name": "ws-042", "fqdn": "ws-042.corp.example", "addresses": ["192.0.2.30"],
                "reason": "beaconing seen from this host"}],
     "hints": {"cves": ["CVE-2024-3094"], "techniques": ["T1190"], "packages": ["xz-utils"]}}
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from src.shared.holds_schema import _INVESTIGATION_ID, HeldHost, Text, _clean, _Strict

HANDOFF_VERSION = 1
MAX_HOSTS = 1000
MAX_HINTS = 200
MAX_HANDOFF_BYTES = 4 << 20
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:@/-]{0,127}")


class HandoffHost(HeldHost):
    """A host IR wants examined: named as IR knows it (a name, FQDN or address), and why."""

    reason: Text = Field(default="", max_length=1000)


class Hints(_Strict):
    cves: tuple[str, ...] = Field(default=(), max_length=MAX_HINTS)
    techniques: tuple[str, ...] = Field(default=(), max_length=MAX_HINTS)
    packages: tuple[str, ...] = Field(default=(), max_length=MAX_HINTS)

    @field_validator("cves")
    @classmethod
    def _cves(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(dict.fromkeys(v.strip().upper() for v in values))
        bad = [v for v in cleaned if not CVE.fullmatch(v)]
        if bad:
            raise ValueError(f"not a CVE id: {bad[0][:40]!r}")
        return cleaned

    @field_validator("techniques")
    @classmethod
    def _techniques(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(dict.fromkeys(v.strip().upper() for v in values))
        bad = [v for v in cleaned if not TECHNIQUE.fullmatch(v)]
        if bad:
            raise ValueError(f"not an ATT&CK technique id: {bad[0][:40]!r}")
        return cleaned

    @field_validator("packages")
    @classmethod
    def _packages(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(dict.fromkeys(v.strip() for v in values))
        bad = [v for v in cleaned if not PACKAGE.fullmatch(v)]
        if bad:
            raise ValueError(f"not a package name: {bad[0][:40]!r}")
        return cleaned


class Handoff(_Strict):
    handoff_version: Literal[1]
    investigation_id: str
    created_at: AwareDatetime
    created_by: Annotated[Text, Field(min_length=1, max_length=200)]
    hosts: tuple[HandoffHost, ...] = Field(min_length=1, max_length=MAX_HOSTS)
    hints: Hints = Field(default_factory=Hints)

    @field_validator("investigation_id")
    @classmethod
    def _investigation(cls, value: str) -> str:
        if not _INVESTIGATION_ID.fullmatch(value):
            raise ValueError("investigation_id must be a plain identifier (letters, digits, . _ : -)")
        return value

    @model_validator(mode="after")
    def _distinct(self) -> Handoff:
        keys = [(h.name, h.fqdn, h.addresses) for h in self.hosts]
        if len(set(keys)) != len(keys):
            raise ValueError("a host is listed twice")
        return self


# -- posture -> IR: the report on a handoff (src/posture/handoff.py writes it, IR reads it) ----------
# Read leniently (posture may add fields) but typed: a value of the wrong shape is refused, and
# every string that came from a scanned host is untrusted data.

MAX_TEXT = 256


class _Lenient(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


ShortText = Annotated[str, AfterValidator(_clean), Field(max_length=MAX_TEXT)]


class ReportMatch(_Lenient):
    host: ShortText
    in_scope: bool = False
    refused: tuple[ShortText, ...] = Field(default=(), max_length=50)
    active: int = Field(default=0, ge=0)
    integrity_leads: int = Field(default=0, ge=0)
    hinted_cves: dict[str, tuple[dict[str, Any], ...]] = Field(default_factory=dict, max_length=MAX_HINTS)
    packages: dict[ShortText, tuple[ShortText, ...] | None] = Field(default_factory=dict, max_length=MAX_HINTS)

    @field_validator("hinted_cves")
    @classmethod
    def _cve_keys(cls, value: dict[str, Any]) -> dict[str, Any]:
        bad = [k for k in value if not CVE.fullmatch(k)]
        if bad:
            raise ValueError(f"not a CVE id: {bad[0][:40]!r}")
        return value


class ReportHost(_Lenient):
    as_named: HeldHost
    reason: Text = Field(default="", max_length=1000)
    known_to_posture: bool = False
    matched: tuple[ReportMatch, ...] = Field(default=(), max_length=50)


class HandoffReport(_Lenient):
    report_version: Literal[1]
    label: str
    investigation_id: str
    generated_at: AwareDatetime
    hosts: tuple[ReportHost, ...] = Field(default=(), max_length=MAX_HOSTS)

    @field_validator("label")
    @classmethod
    def _labelled(cls, value: str) -> str:
        if not value.startswith("posture context, not evidence"):
            raise ValueError("a posture handoff report is labelled as posture context, not evidence")
        return value

    @field_validator("investigation_id")
    @classmethod
    def _investigation(cls, value: str) -> str:
        if not _INVESTIGATION_ID.fullmatch(value):
            raise ValueError("investigation_id must be a plain identifier (letters, digits, . _ : -)")
        return value
