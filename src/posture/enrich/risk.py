"""A finding's risk: KEV, EPSS, the CISA SSVC decision and its BOD 26-04 due date.

Computed when findings are read or sent, from the installed feeds and the host's attributes, so
a KEV addition or a new Vulnrichment assessment changes the next listing without a rescan.

- SSVC (CISA Coordinator 2.0.3): Exploitation = active if in KEV, else Vulnrichment's; Automatable
  and Technical Impact from Vulnrichment; Mission and Well-Being from the host (or its asset class,
  or the default). Any point unknown: no decision, and the missing points are named.
- The due date comes from `risk.sla_policy`: BOD 26-04 below, or PCI DSS v4.0.1 / the
  organisation's own mapping (src/posture/enrich/sla_packs.py); none for fixed or excepted findings.
- BOD 26-04 (when `risk.sla_policy` is bod-26-04): Table 1 from in KEV,
  publicly exposed, automatable and technical impact. Anything unknown (exposure not stated, no
  usable KEV, no Vulnrichment assessment) takes the value giving the shorter timeline, and
  `assumed` names it. The clock starts at whichever came first, the KEV listing or the finding's
  first sighting; "fix on system upgrade" has no date.
- A feed that is missing, stale or future-dated is unknown, never "no": without a usable KEV
  catalogue nothing is reported "not in KEV", and Vulnrichment cannot lower Exploitation.

Elasticsearch gets EPSS as a percentile floor (0.99, 0.95, 0.9, 0.75, 0.5, 0) rather than the
daily-moving score, so its history is not rewritten every day; the CLI shows exact values.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from src.posture import host_attributes
from src.posture.config.models import PostureConfig
from src.posture.enrich import sla_packs, ssvc
from src.posture.enrich.feeds import FeedReader, Feeds
from src.posture.home import PostureHome

EPSS_FLOORS = (0.99, 0.95, 0.9, 0.75, 0.5, 0.0)
NO_DUE_DATE = ("fixed", "accepted", "not_affected", "false_positive")  # fixed, or an exception is in force


def _day(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


class Enricher:
    def __init__(self, home: PostureHome, config: PostureConfig, now: datetime | None = None) -> None:
        self.config = config.risk
        self.reader = FeedReader(home)
        self.hosts = host_attributes.load(home)
        moment = now or datetime.now(timezone.utc)
        statuses = {s.feed: s for s in Feeds(home, config.data_sources.feeds).status()}
        # a stale or future-dated KEV is not evidence that a CVE is *not* exploited: treat as unknown
        self.kev_usable = "kev" in self.reader.available() and statuses["kev"].fresh(moment)
        self.kev_as_of = statuses["kev"].built.date().isoformat() if statuses["kev"].built else None

    def close(self) -> None:
        self.reader.close()

    def __enter__(self) -> Enricher:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _mission(self, host_id: str) -> tuple[str, str]:
        attributes = self.hosts.get(host_id.lower())
        if attributes and attributes.mission_impact:
            return attributes.mission_impact, "host"
        by_class = self.config.mission_impact_by_asset_class
        if attributes and attributes.asset_class in by_class:
            return by_class[attributes.asset_class], f"asset class {attributes.asset_class}"
        return self.config.mission_impact_default, "default"

    def _kev(self, cve: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        entry = self.reader.lookup("kev", cve)
        if entry is not None:  # a listing is evidence even in an old catalogue
            return entry, {
                "listed": True,
                "date_added": entry["date_added"],
                "due_date": entry["due_date"],
                "ransomware": bool(entry["ransomware"]),
                "as_of": self.kev_as_of,
            }
        return None, {"listed": False if self.kev_usable else None, "as_of": self.kev_as_of}

    def _exploitation(self, kev: dict | None, points: dict[str, Any]) -> str | None:
        """KEV => active. Otherwise Vulnrichment, but only with a usable KEV catalogue: without
        one, Vulnrichment (which lags KEV) may raise it to active, never lower it to none."""
        if kev:
            return "active"
        assessed = points.get("exploitation")
        return assessed if self.kev_usable or assessed == "active" else None

    def _ssvc(self, cve: str, kev: dict | None, host_id: str) -> dict[str, Any]:
        points = self.reader.lookup("vulnrichment", cve) or {}
        mission, mission_source = self._mission(host_id)
        values = {
            "exploitation": self._exploitation(kev, points),
            "automatable": points.get("automatable"),
            "technical_impact": points.get("technical_impact"),
            "mission_impact": mission,
        }
        missing = [name for name, value in values.items() if value is None]
        decision = None if missing else ssvc.decision(*values.values())  # type: ignore[arg-type]
        return {
            "model": ssvc.MODEL,
            **values,
            "mission_impact_from": mission_source,
            "decision": decision,
            "missing": missing,
        }

    def _sla(self, kev: dict | None, points: dict[str, Any], host_id: str, posture: dict[str, Any]) -> dict | None:
        """BOD 26-04. Whatever is unknown (exposure, KEV, Vulnrichment's points) takes the value
        that gives the shorter timeline, and the result says which were assumed."""
        if self.config.sla_policy != ssvc.POLICY or posture.get("state") in NO_DUE_DATE:
            return None
        attributes = self.hosts.get(host_id.lower())
        exposed = attributes.publicly_exposed if attributes else None
        listed = kev is not None or not self.kev_usable
        automatable, impact = points.get("automatable") or "yes", points.get("technical_impact") or "total"
        assumed = [
            name
            for name, unknown in (
                ("publicly_exposed", exposed is None),
                ("in_kev", kev is None and not self.kev_usable),
                ("automatable", points.get("automatable") is None),
                ("technical_impact", points.get("technical_impact") is None),
            )
            if unknown
        ]
        timeline = ssvc.timeline(listed, exposed is not False, automatable, impact)
        days = ssvc.TIMELINE_DAYS.get(timeline or "")
        starts = [d for d in (_day(kev["date_added"]) if kev else None, _day(posture.get("first_seen"))) if d]
        start = min(starts) if starts else None
        due = (start + timedelta(days=days)).isoformat() if start and days is not None else None
        return {
            "policy": ssvc.POLICY,
            "publicly_exposed": exposed is not False,
            "exposure_assumed": exposed is None,
            "assumed": assumed,
            "timeline": timeline,
            "start": start.isoformat() if start else None,
            "due": due,
            "forensic_triage": bool(timeline and "forensic" in timeline),
        }

    def _pack(self, document: dict[str, Any], kev: dict | None, decision: dict[str, Any]) -> dict | None:
        """PCI DSS v4.0.1 or the organisation's mapping, when one of them is the policy."""
        posture = document.get("posture") or {}
        if (
            self.config.sla_policy not in (sla_packs.PCI_POLICY, sla_packs.CUSTOM_POLICY)
            or posture.get("state") in NO_DUE_DATE
        ):
            return None
        starts = [d for d in (_day(kev["date_added"]) if kev else None, _day(posture.get("first_seen"))) if d]
        start, severity = (min(starts) if starts else None), str((document.get("vulnerability") or {}).get("severity"))
        if self.config.sla_policy == sla_packs.PCI_POLICY:
            return sla_packs.pci(self.config.sla_pci, severity, kev, start)
        return sla_packs.custom(self.config.sla_custom, severity, decision.get("decision"), kev, start)

    def risk(self, document: dict[str, Any]) -> dict[str, Any] | None:
        """`posture.risk` for one ECS finding document; for a vulnerability that is not a CVE only
        the due date of pci-dss-4 or custom; None otherwise."""
        cve = str((document.get("vulnerability") or {}).get("id", ""))
        if not cve.startswith("CVE-"):  # a GHSA, OSV or distro advisory: no KEV, EPSS or SSVC, but a due date
            sla = self._pack(document, None, {}) if document.get("vulnerability") else None
            return (
                {"kev": {"listed": None, "as_of": self.kev_as_of}, "epss": None, "ssvc": {}, "sla": sla}
                if sla
                else None
            )
        host_id = str((document.get("host") or {}).get("id", ""))
        kev, kev_view = self._kev(cve)
        epss = self.reader.lookup("epss", cve)
        decision = self._ssvc(cve, kev, host_id)
        points = {k: decision[k] for k in ("automatable", "technical_impact")}
        sla = self._sla(kev, points, host_id, document.get("posture") or {}) or self._pack(document, kev, decision)
        return {
            "kev": kev_view,
            "epss": {"score": epss["score"], "percentile": epss["percentile"]} if epss else None,
            "ssvc": decision,
            **({"sla": sla} if sla else {}),
        }

    def enrich(self, document: dict[str, Any], *, for_store: bool = False) -> dict[str, Any]:
        """The document with `posture.risk` (a new dict; the input is not changed)."""
        risk = self.risk(document)
        if risk is None:
            return document
        if for_store and risk["epss"]:
            percentile = risk["epss"]["percentile"]
            risk = {**risk, "epss": {"percentile_floor": next(f for f in EPSS_FLOORS if percentile >= f)}}
        return {**document, "posture": {**document["posture"], "risk": risk}}


def due_within(risk: dict[str, Any] | None, now: datetime, days: int) -> bool:
    """Due within `days` of today (UTC; overdue included)."""
    due = _day(((risk or {}).get("sla") or {}).get("due"))
    return due is not None and due <= (now.astimezone(timezone.utc).date() + timedelta(days=days))
