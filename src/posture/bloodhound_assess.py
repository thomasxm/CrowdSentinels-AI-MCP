"""posture's assessment of the organisation's BloodHound CE graph (plan P6): a fixed set of read-only
Cypher queries, asked with the Read-Only token, turned into findings for one domain (host id
`ad:<domain>`, layer `active_directory`, scanner `bloodhound`). They are exposures BloodHound sees
across objects: what Tier Zero is reachable from, not single settings (those are posture's own AD
and AD CS checks, which BloodHound's AD CS edges confirm independently).

The domain must be one the inventory names (`posture_ad_domain`), and BloodHound must hold
collected data for it (not a domain it only knows of through a trust). It is checked against a
strict pattern before it goes into a query (the Cypher endpoint takes no parameters). BloodHound
answers a query with no result with 404, which is "nothing found". A reply of the wrong shape, an
empty success, edges whose ends are missing, or a query that reached its limit make the run
partial, so nothing retires; any other failure stops it with nothing filed. Names in the graph
are the directory's data: kept to printable characters in titles.

What a DCOnly collection cannot show (sessions, local groups outside GPOs, CA registry settings
behind some ESC6, ESC9 and ESC10 edges) is not assessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from src.posture import bloodhound
from src.posture.scanners.ad import host_id, run_label
from src.posture.service import PostureError, ServiceContext, ingest_batch, inventory_ad_domains

SCANNER = "bloodhound"
LAYER = "active_directory"
LIMIT = 1000
_DOMAIN = re.compile(r"[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){1,8}")
ESCALATION_EDGES = ("ADCSESC1", "ADCSESC3", "ADCSESC4", "ADCSESC6a", "ADCSESC6b", "ADCSESC9a", "ADCSESC9b",
                    "ADCSESC10a", "ADCSESC10b", "ADCSESC13", "GoldenCert")  # fmt: skip
# DCSync itself (both replication rights), or a right that grants it in one step
DCSYNC_EDGES = ("DCSync", "AllExtendedRights", "GenericAll", "WriteDacl", "WriteOwner", "Owns")
CONTROL_EDGES = ("GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights",
                 "ForceChangePassword", "AddMember", "AddSelf", "AddKeyCredentialLink", "WriteSPN",
                 "WriteAccountRestrictions", "AddAllowedToAct", "ReadLAPSPassword", "ReadGMSAPassword",
                 "AdminTo", "CanRDP", "CanPSRemote")  # fmt: skip
# every user or computer of a domain is in these: Domain Users, Domain Computers, BUILTIN\Users,
# Authenticated Users, Everyone (domain groups end in their RID, well-known ones in their SID)
EVERYONE_LIKE = ("-513", "-515", "-S-1-5-32-545", "S-1-5-11", "S-1-1-0")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str  # {source}, {target}, {edges}
    cypher: str  # {domain}: the upper-cased domain, checked first
    paths: bool = False  # returns paths (one finding per edge's source, and target if the title names it)
    refs: tuple[str, ...] = ()


def _everyone_like(variable: str) -> str:
    return " OR ".join(f"{variable}.objectid ENDS WITH '{suffix}'" for suffix in EVERYONE_LIKE)


RULES = (
    Rule("bloodhound.adcs_escalation", "critical",
         "{source} can obtain a certificate that authenticates as anyone in the domain ({edges}), and is not Tier Zero",
         f"MATCH p=(s:Base)-[:{'|'.join(ESCALATION_EDGES)}]->(d:Domain {{name: '{{domain}}'}}) "
         f"WHERE NOT s:Tag_Tier_Zero RETURN p LIMIT {LIMIT}", paths=True, refs=("attack:T1649",)),
    Rule("bloodhound.dcsync", "critical",
         "{source} can replicate the domain's secrets, or grant itself that right ({edges}), and is not Tier Zero",
         f"MATCH p=(s:Base)-[:{'|'.join(DCSYNC_EDGES)}]->(d:Domain {{name: '{{domain}}'}}) "
         f"WHERE NOT s:Tag_Tier_Zero RETURN p LIMIT {LIMIT}", paths=True, refs=("attack:T1003.006",)),
    Rule("bloodhound.unconstrained_delegation", "high",
         "{source} is trusted for unconstrained delegation and is not Tier Zero: whoever controls it can "
         "impersonate anyone who connects to it",
         f"MATCH (s:Computer) WHERE s.unconstraineddelegation = true AND s.domain = '{{domain}}' "
         f"AND NOT s:Tag_Tier_Zero RETURN s LIMIT {LIMIT}", refs=("attack:T1558",)),
    Rule("bloodhound.kerberoastable_tier_zero", "high",
         "{source} is Tier Zero and Kerberoastable (an enabled user with a service principal name)",
         f"MATCH (s:User) WHERE s:Tag_Tier_Zero AND s.hasspn = true AND s.enabled = true AND s.domain = "
         f"'{{domain}}' AND NOT s.objectid ENDS WITH '-502' AND NOT COALESCE(s.gmsa, false) = true "
         f"AND NOT COALESCE(s.msa, false) = true RETURN s LIMIT {LIMIT}", refs=("attack:T1558.003",)),
    Rule("bloodhound.everyone_controls", "high",
         "{source}, which every user or computer of the domain is in, has {edges} on {target}",
         f"MATCH p=(s:Base)-[:{'|'.join(CONTROL_EDGES)}]->(t:Base) WHERE ({_everyone_like('s')}) "
         f"AND s.domain = '{{domain}}' AND t.domain = '{{domain}}' RETURN p LIMIT {LIMIT}", paths=True),
)  # fmt: skip
HELD = "MATCH (d:Domain {name: '{domain}'}) WHERE d.collected = true RETURN d LIMIT 2"


def _text(value: Any, limit: int = 120) -> str:
    """A string from the graph, printable characters only; anything that is not a string is ""."""
    return "".join(c for c in value if c.isprintable())[:limit] if isinstance(value, str) else ""


def _ask(api: bloodhound.Client, cypher: str, domain: str, properties: bool = False) -> dict[str, Any] | None:
    """BloodHound's `data` ({nodes, edges}); {} for its 404 (no result); None for a reply posture
    cannot use."""
    query = cypher.replace("{domain}", domain.upper())
    try:
        reply = api.request("POST", "/api/v2/graphs/cypher", {"query": query, "include_properties": properties})
    except bloodhound.BloodHoundError as exc:
        if exc.status == 404:
            return {}
        raise
    body = reply.get("data") if isinstance(reply, dict) else None
    if not isinstance(body, dict) or not isinstance(body.get("nodes"), dict):
        return None
    if not isinstance(body.get("edges", []), list):
        return None
    return body


def _findings(rule: Rule, domain: str, body: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """(findings, whether the reply was whole): one finding per source (node rules) or per source
    and target (path rules), edges merged. An edge or node posture cannot place is not whole."""
    nodes, edges = body.get("nodes") or {}, body.get("edges") or []
    grouped: dict[tuple[str, str], set[str]] = {}
    whole = len(edges if rule.paths else nodes) < LIMIT
    if rule.paths:
        whole = whole and (bool(edges) or not body)  # a success with no edge is not BloodHound's "none"
        for edge in edges:
            source = nodes.get(str(edge.get("source"))) if isinstance(edge, dict) else None
            target = nodes.get(str(edge.get("target"))) if isinstance(edge, dict) else None
            if not isinstance(source, dict) or not isinstance(target, dict):
                whole = False
                continue
            if source.get("isTierZero") is True:
                continue  # the query filters Tier Zero sources; a reply that disagrees is not trusted for them
            named, kind = _text(target.get("label")) if "{target}" in rule.title else "-", _text(edge.get("kind"), 40)
            if not named or not kind:  # an edge posture cannot name or type is not read whole
                whole = False
                continue
            key = (_text(source.get("label")), named if "{target}" in rule.title else "")
            grouped.setdefault(key, set()).add(kind)
    else:
        whole = whole and (bool(nodes) or not body)
        for node in nodes.values():
            if isinstance(node, dict) and _text(node.get("label")):
                grouped.setdefault((_text(node.get("label")), ""), set())
            else:
                whole = False
    found = []
    for (source, target), kinds in sorted(grouped.items()):
        if not source:
            whole = False
            continue
        title = rule.title.format(source=source, target=target, edges=", ".join(sorted(kinds)))
        found.append({
            "host_id": host_id(domain), "layer": LAYER, "confidence": "high",
            "rule": {"id": rule.id, "name": rule.id.removeprefix("bloodhound."), "ruleset": "bloodhound",
                     "severity": rule.severity},
            "title": title[:300],
            "package": {"name": f"{source} -> {target}" if target else source, "type": "ad_principal"},
            "control_refs": list(rule.refs),
        })  # fmt: skip
    return found, whole


def _version(api: bloodhound.Client) -> str:
    try:
        answer = ((api.request("GET", "/api/version") or {}).get("data") or {}).get("server_version")
    except (bloodhound.BloodHoundError, AttributeError):
        return "unknown"
    text = _text(answer or "", 40)
    return text if re.fullmatch(r"v?[0-9][0-9A-Za-z.+-]{0,38}", text) else "unknown"


def _held(api: bloodhound.Client, domain: str) -> str:
    """When BloodHound last collected `domain`; PostureError when it holds no collected data."""
    body = _ask(api, HELD, domain, properties=True) or {}
    held = [n for n in (body.get("nodes") or {}).values() if isinstance(n, dict)]
    if not held:
        raise PostureError(
            f"BloodHound holds no collected data for {domain}: collect it first (scan --layer bloodhound)"
        )
    if len(held) > 1:  # the queries match by name: a rebuilt domain's old data would be read as its own
        raise PostureError(f"BloodHound holds more than one collected domain named {domain} (different SIDs): "
                           "clear the stale one's data in BloodHound before assessing")  # fmt: skip
    node = held[0]
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    when = props.get("lastcollected") or node.get("lastSeen")
    return _text(str(when) if isinstance(when, (str, int, float)) and not isinstance(when, bool) else "unknown", 40)


def assess(ctx: ServiceContext, domain: str, actor: str) -> dict[str, Any]:
    """Run every rule for `domain` and ingest the findings: {domain, collected, rules: [{rule,
    found, complete}], complete, ingested}."""
    domain = (domain or "").strip().lower()
    if not _DOMAIN.fullmatch(domain):
        raise PostureError("domain: a DNS domain name (e.g. corp.example)")
    if domain not in inventory_ad_domains(ctx):
        raise PostureError(f"{domain} is no domain the inventory names (posture_ad_domain): not assessed")
    api = bloodhound.client(ctx, "read")
    collected = _held(api, domain)
    rows, findings, complete = [], [], True
    for rule in RULES:
        body = _ask(api, rule.cypher, domain)
        found, whole = _findings(rule, domain, body) if body is not None else ([], False)
        rows.append({"rule": rule.id, "found": len(found), "complete": whole})
        findings += found
        complete = complete and whole
    observed = ctx.now()
    batch = {
        "batch_version": 1,
        # to the microsecond: two assessments in one second are two runs
        "run_id": f"bloodhound-{run_label(domain)}-{observed:%Y%m%dT%H%M%S%fZ}",
        "scanner": {"name": SCANNER, "version": _version(api)},
        "observed_at": observed.isoformat(),
        "coverage": [{"host_id": host_id(domain), "host_name": f"{domain} (Active Directory)", "layer": LAYER,
                      "complete": complete}],
        "findings": findings,
    }  # fmt: skip
    ingested = ingest_batch(ctx, json.dumps(batch).encode(), f"bloodhound:{domain}", actor)
    return {"domain": domain, "collected": collected, "rules": rows, "complete": complete, "ingested": ingested}
