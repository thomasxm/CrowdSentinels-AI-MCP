"""IR host holds (plan §15.2): the contract between the IR toolset (writer) and posture (reader).

IR records a hold when a host is under investigation, so posture does not change the host before
evidence is collected. Posture only reads this file: scans of a held host need an operator's
explicit acknowledgement naming the investigation, and remediation is refused until IR releases
the hold. Posture never edits investigation state.

File format (JSON, UTF-8):

    {"holds_version": 1,
     "holds": [{"investigation_id": "INV-2026-0042",
                "host": {"id": "...", "name": "ws-042", "fqdn": "ws-042.corp.example",
                         "addresses": ["192.0.2.30"]},
                "reason": "suspected credential theft",
                "held_by": "analyst@soc", "held_at": "2026-11-13T10:00:00+00:00",
                "released_at": null, "released_by": null, "evidence_collected": null}]}

A host is named by the identifiers IR has: at least one name, FQDN or address (an `id` alone
cannot be matched to an inventory reliably). A release names who released it and records whether
evidence was collected. Free text is stripped of control characters.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

HOLDS_VERSION = 1
MAX_HOLDS = 100_000
_INVESTIGATION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_HOST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:{}-]{0,253}")
_LABEL = r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.?")


def _clean(value: str) -> str:
    """Drop control, format, separator and surrogate characters (terminal escapes, bidi overrides)."""
    return "".join(ch for ch in value if unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}).strip()


Text = Annotated[str, AfterValidator(_clean)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HeldHost(_Strict):
    id: str | None = None
    name: str | None = None
    fqdn: str | None = None
    addresses: tuple[str, ...] = ()

    @field_validator("id")
    @classmethod
    def _host_id(cls, value: str | None) -> str | None:
        if value is not None and not _HOST_ID.fullmatch(value):
            raise ValueError("host.id must be a plain identifier")
        return value

    @field_validator("name", "fqdn")
    @classmethod
    def _hostname(cls, value: str | None) -> str | None:
        if value is not None and not _HOSTNAME.fullmatch(value):
            raise ValueError("must be a hostname")
        return value

    @field_validator("addresses")
    @classmethod
    def _addresses(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise ValueError(f"invalid address {value!r}") from exc
        return values

    @model_validator(mode="after")
    def _identified(self) -> HeldHost:
        if not (self.name or self.fqdn or self.addresses):
            raise ValueError("a held host needs a name, fqdn or address (an id alone cannot be matched)")
        return self


def _required(value: str, what: str) -> str:
    if not value:
        raise ValueError(f"{what} must not be empty")
    return value


class Hold(_Strict):
    investigation_id: str
    host: HeldHost
    reason: Text = Field(default="", max_length=2000)
    held_by: Annotated[Text, Field(max_length=200), AfterValidator(lambda v: _required(v, "held_by"))]
    held_at: AwareDatetime
    released_at: AwareDatetime | None = None
    released_by: Text | None = Field(default=None, max_length=200)
    evidence_collected: bool | None = None

    @field_validator("investigation_id")
    @classmethod
    def _investigation(cls, value: str) -> str:
        if not _INVESTIGATION_ID.fullmatch(value):
            raise ValueError("investigation_id must be a plain identifier (letters, digits, . _ : -)")
        return value

    @model_validator(mode="after")
    def _release(self) -> Hold:
        released = self.released_at is not None
        if released and not (self.released_by and self.evidence_collected is not None):
            raise ValueError("a release must name released_by and record evidence_collected")
        if not released and (self.released_by or self.evidence_collected is not None):
            raise ValueError("released_by/evidence_collected belong to a release (released_at)")
        if released and self.released_at < self.held_at:  # type: ignore[operator]
            raise ValueError("released_at is before held_at")
        return self

    def active(self, now: datetime) -> bool:
        return self.released_at is None or self.released_at > now


class HoldsFile(_Strict):
    holds_version: Literal[1]
    holds: tuple[Hold, ...] = Field(default=(), max_length=MAX_HOLDS)
