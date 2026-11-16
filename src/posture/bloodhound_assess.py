"""posture's assessment of the organisation's BloodHound CE graph (plan P6): a fixed set of read-only
Cypher queries, asked with the Read-Only token, turned into findings for one domain (host id
`ad:<domain>`, layer `active_directory`, scanner `bloodhound`). They are exposures BloodHound sees
across objects: what Tier Zero is reachable from, not single settings (those are posture's own AD
and AD CS checks, which BloodHound's AD CS edges confirm independently).

The domain must be one the inventory names (`posture_ad_domain`), and BloodHound must hold it. It
is checked against a strict pattern before it goes into a query (the Cypher endpoint takes no
parameters). BloodHound answers a query with no result with 404, which is "nothing found"; any
other failure, or a query that reached its limit, leaves the assessment partial: then nothing
retires. Names in the graph are the directory's data: kept to printable characters in titles.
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
DCSYNC_EDGES = ("DCSync", "GetChangesAll", "AllExtendedRights", "GenericAll")
CONTROL_EDGES = ("GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights",
                 "ForceChangePassword", "AddMember", "AddSelf", "AddKeyCredentialLink", "WriteSPN",
                 "WriteAccountRestrictions", "AddAllowedToAct", "ReadLAPSPassword", "ReadGMSAPassword")  # fmt: skip
# every user and computer of a domain is in these (their SIDs end so, or are these well-known SIDs)
EVERYONE_LIKE = ("-513", "-515", "S-1-5-11", "S-1-1-0")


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
         "{source} can replicate the domain's secrets (DCSync: {edges}) and is not Tier Zero",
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
         f"AND t.domain = '{{domain}}' RETURN p LIMIT {LIMIT}", paths=True),
)  # fmt: skip


def _text(value: Any, limit: int = 120) -> str:
    return "".join(c for c in str(value) if c.isprintable())[:limit]


def _query(api: bloodhound.Client, rule: Rule, domain: str) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """(nodes, data, complete): BloodHound's 404 for no result is an empty, complete answer."""
    cypher = rule.cypher.replace("{domain}", domain.upper())
    try:
        data = api.request("POST", "/api/v2/graphs/cypher", {"query": cypher, "include_properties": True}) or {}
    except bloodhound.BloodHoundError as exc:
        if exc.status == 404:
            return {}, {"edges": []}, True
        raise
    body = data.get("data") if isinstance(data, dict) else None
    if not isinstance(body, dict):
        return {}, {"edges": []}, False
    nodes = body.get("nodes") if isinstance(body.get("nodes"), dict) else {}
    edges = body.get("edges") if isinstance(body.get("edges"), list) else []
    hit_limit = len(edges) >= LIMIT or (not edges and len(nodes) >= LIMIT)
    return nodes, {"edges": edges}, not hit_limit


def _findings(rule: Rule, domain: str, nodes: dict[str, Any], data: dict[str, Any]) -> list[dict[str, Any]]:
    """One finding per source (node rules) or per source and target (edge rules), edges merged."""
    grouped: dict[tuple[str, str], set[str]] = {}
    edges = [e for e in data["edges"] if isinstance(e, dict)]
    if rule.paths:
        for edge in edges:
            source, target = nodes.get(str(edge.get("source"))), nodes.get(str(edge.get("target")))
            if not isinstance(source, dict) or not isinstance(target, dict) or source.get("isTierZero") is True:
                continue  # the query filters Tier Zero sources; a reply that disagrees is not trusted for them
            key = (_text(source.get("label")), _text(target.get("label")) if "{target}" in rule.title else "")
            grouped.setdefault(key, set()).add(_text(edge.get("kind"), 40))
    else:
        for node in nodes.values():
            if isinstance(node, dict):
                grouped.setdefault((_text(node.get("label")), ""), set())
    found = []
    for (source, target), kinds in sorted(grouped.items()):
        if not source:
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
    return found


def _version(api: bloodhound.Client) -> str:
    answer = ((api.request("GET", "/api/version") or {}).get("data") or {}).get("server_version")
    text = _text(answer or "", 40)
    return text if re.fullmatch(r"v?[0-9][0-9A-Za-z.+-]{0,38}", text) else "unknown"


def assess(ctx: ServiceContext, domain: str, actor: str) -> dict[str, Any]:
    """Run every rule for `domain` and ingest the findings: {domain, rules: [{rule, found, complete}],
    complete, ingested}."""
    domain = (domain or "").strip().lower()
    if not _DOMAIN.fullmatch(domain):
        raise PostureError("domain: a DNS domain name (e.g. corp.example)")
    if domain not in inventory_ad_domains(ctx):
        raise PostureError(f"{domain} is no domain the inventory names (posture_ad_domain): not assessed")
    api = bloodhound.client(ctx, "read")
    held, _, _ = _query(api, Rule("held", "info", "", "MATCH (d:Domain {name: '{domain}'}) RETURN d LIMIT 1"), domain)
    if not held:
        raise PostureError(f"BloodHound holds no data for {domain}: collect it first (scan --layer bloodhound)")
    rows, findings, complete = [], [], True
    for rule in RULES:
        nodes, data, whole = _query(api, rule, domain)
        found = _findings(rule, domain, nodes, data)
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
    return {"domain": domain, "rules": rows, "complete": complete, "ingested": ingested}
