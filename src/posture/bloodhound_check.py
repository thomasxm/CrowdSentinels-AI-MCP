"""What posture accepts from a host for BloodHound (src/posture/bloodhound_collect.py): a SharpHound
CE zip that describes the host's inventory domain and nothing else, checked against a compromised
host that tries to rewrite another domain's graph (BloodHound merges nodes by their identifier).

1. Strict reading: SharpHound's own file types only, each once; JSON with no key repeated in any
   letter case (so posture and BloodHound cannot read one file two ways); a decompressed-byte
   budget across every file.
2. Every object the domain's: SID objects under the domain's SID (or the domain-prefixed
   well-known form), GUID objects with a GUID identifier, and any domain, domain SID or DomainSID
   they state the collected one.
3. Bound to what BloodHound already holds (Read-Only token): the domain's SID must be the one
   BloodHound has for that domain, and no other collected domain's; no GUID object may already be
   another domain's.
4. BloodHound gets a zip rebuilt from the checked objects, never the host's bytes.

Field names posture checks must be spelled exactly (BloodHound's reader matches field names in
any letter case). A domain's trusts name other domains' nodes: each target must be a plain
domain SID and DNS name, and may not rename a domain BloodHound already holds. References inside
objects (ACL principals, members, SID history, delegation targets) may name other domains: that is
how trusts look, and it cannot set another domain's properties. The first collection of a domain
BloodHound knows nothing of fixes its SID there: posture has no other source to bind it to.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any

MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # all files together, as read (Python objects are bigger)
# SharpHound CE's output files (SharpHoundCommon DataType): <timestamp>_<type>.json
TYPES = ("users", "groups", "computers", "domains", "gpos", "ous", "containers", "rootcas", "aiacas",
         "ntauthstores", "enterprisecas", "certtemplates", "issuancepolicies", "sites", "siteservers",
         "sitesubnets")  # fmt: skip
SID_TYPES = frozenset({"users", "groups", "computers"})
_MEMBER = re.compile(rf"[0-9]{{8,20}}_({'|'.join(TYPES)})\.json")
_DOMAIN_SID = re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")
_GUID = re.compile(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}")
_DNS = re.compile(r"[A-Z0-9](?:[A-Z0-9-]{0,62}[.])+[A-Z0-9-]{1,63}")
LOOKUP_CHUNK = 200
# fields posture checks: BloodHound's reader (Go) matches field names in any letter case, so a key
# that is one of these in another spelling would be read as it while posture's check missed it
CHECKED_FIELDS = ("ObjectIdentifier", "Properties", "DomainSID", "Trusts", "TargetDomainSid", "TargetDomainName")
_CANONICAL = {name.casefold(): name for name in CHECKED_FIELDS}


class CollectionRefused(ValueError):
    """A collection posture will not upload; the message says why (no host text in it)."""


@dataclass
class Collection:
    domain: str  # upper-case
    sid: str
    documents: dict[str, dict[str, Any]] = field(default_factory=dict)  # type -> the file's JSON
    guids: list[str] = field(default_factory=list)
    trusts: list[tuple[str, str]] = field(default_factory=list)  # (target SID, target name)
    objects: int = 0


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:
        folded = key.casefold()
        if folded in seen:
            raise CollectionRefused("a JSON object in it repeats a key (in some letter case)")
        seen.add(folded)
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise CollectionRefused(f"it holds {name}, which BloodHound's reader refuses")


def _spelled(item: dict[str, Any]) -> bool:
    """Every key that is a checked field in some letter case is spelled exactly so."""
    return all(_CANONICAL.get(key.casefold(), key) == key for key in item)


def _members(bundle: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    members: dict[str, zipfile.ZipInfo] = {}
    for info in bundle.infolist():
        match = _MEMBER.fullmatch(info.filename)
        if not match or match.group(1) in members:
            raise CollectionRefused("it holds a file that is not one of SharpHound's (or one twice)")
        members[match.group(1)] = info
    if sum(i.file_size for i in members.values()) > MAX_UNCOMPRESSED_BYTES:
        raise CollectionRefused(f"it unpacks to more than {MAX_UNCOMPRESSED_BYTES} bytes")
    if "domains" not in members:
        raise CollectionRefused("it has no domains file")
    return members


def _document(bundle: zipfile.ZipFile, info: zipfile.ZipInfo, kind: str, budget: list[int]) -> dict[str, Any]:
    with bundle.open(info) as member:
        raw = member.read(budget[0] + 1)
    budget[0] -= len(raw)
    if budget[0] < 0:
        raise CollectionRefused(f"it unpacks to more than {MAX_UNCOMPRESSED_BYTES} bytes")
    document = json.loads(raw, object_pairs_hook=_no_repeats, parse_constant=_no_constant)
    if not isinstance(document, dict) or set(document) != {"data", "meta"}:
        raise CollectionRefused(f"its {kind} file is not SharpHound's shape")
    meta, data = document["meta"], document["data"]
    if not isinstance(meta, dict) or meta.get("type") != kind or not isinstance(data, list):
        raise CollectionRefused(f"its {kind} file is not SharpHound's shape")
    return document


def _belongs(item: Any, kind: str, collection: Collection) -> bool:
    if not isinstance(item, dict) or not _spelled(item) or not isinstance(item.get("ObjectIdentifier"), str):
        return False
    if not isinstance(item.get("Properties"), dict):
        return False  # SharpHound always writes them; posture judges an object by them
    identifier = item["ObjectIdentifier"].upper()
    props = item["Properties"]
    for stated, expected in ((props.get("domain"), collection.domain), (props.get("domainsid"), collection.sid),
                             (item.get("DomainSID"), collection.sid)):  # fmt: skip
        if stated is not None and str(stated).upper() != expected:
            return False
    if kind == "domains":
        return identifier == collection.sid
    if kind in SID_TYPES:
        return identifier.startswith(f"{collection.sid}-") or identifier.startswith(f"{collection.domain}-S-1-")
    if not _GUID.fullmatch(identifier) or (props.get("domain") is None and props.get("domainsid") is None):
        return False
    collection.guids.append(identifier)
    return True


def parse_collection(data: bytes, domain: str) -> Collection:
    """The checked collection (steps 1 and 2); raises CollectionRefused."""
    domain = domain.upper()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            members, budget = _members(bundle), [MAX_UNCOMPRESSED_BYTES]
            documents = {kind: _document(bundle, info, kind, budget) for kind, info in members.items()}
    except CollectionRefused:
        raise
    except (zipfile.BadZipFile, ValueError, KeyError, RuntimeError, OSError, RecursionError):
        raise CollectionRefused("it cannot be read as a SharpHound zip") from None
    domains = documents["domains"]["data"]
    if len(domains) != 1 or not isinstance(domains[0], dict):
        raise CollectionRefused("its domains file does not hold exactly one domain")
    props = domains[0].get("Properties") if isinstance(domains[0].get("Properties"), dict) else {}
    sid = str(domains[0].get("ObjectIdentifier", "")).upper()
    if str(props.get("name", "")).upper() != domain or not _DOMAIN_SID.fullmatch(sid):
        raise CollectionRefused("it describes another domain")
    collection = Collection(domain, sid, documents)
    _trusts(domains[0], collection)
    for kind, document in documents.items():
        if not all(_belongs(item, kind, collection) for item in document["data"]):
            raise CollectionRefused(f"its {kind} file holds objects of another domain")
        collection.objects += len(document["data"])
    return collection


def _trusts(domain: dict[str, Any], collection: Collection) -> None:
    """A domain's trusts name and SID other domains' nodes in BloodHound: each must be a plain
    trust entry, its target another domain by a domain SID and a DNS name."""
    trusts = domain.get("Trusts", [])
    if not isinstance(trusts, list):
        raise CollectionRefused("its domain's trusts are not SharpHound's shape")
    for trust in trusts:
        if not isinstance(trust, dict) or not _spelled(trust):
            raise CollectionRefused("its domain's trusts are not SharpHound's shape")
        target_sid = str(trust.get("TargetDomainSid", "")).upper()
        target_name = str(trust.get("TargetDomainName", "")).upper()
        if not _DOMAIN_SID.fullmatch(target_sid) or not _DNS.fullmatch(target_name) or len(target_name) > 253:
            raise CollectionRefused("a trust in it names no plain domain")
        if target_sid == collection.sid or target_name == collection.domain:
            raise CollectionRefused("a trust in it names the collected domain itself")
        collection.trusts.append((target_sid, target_name))


def _ask(api: Any, query: str) -> dict[str, Any]:
    """The nodes a read-only query found ({} for BloodHound's 404); failures are refusals."""
    from src.posture import bloodhound

    try:
        reply = api.request("POST", "/api/v2/graphs/cypher", {"query": query, "include_properties": True})
    except bloodhound.BloodHoundError as exc:
        if exc.status == 404:
            return {}
        raise CollectionRefused(f"BloodHound could not be asked about it ({exc})") from None
    body = reply.get("data") if isinstance(reply, dict) else None
    nodes = body.get("nodes") if isinstance(body, dict) else None
    if not isinstance(nodes, dict):
        raise CollectionRefused("BloodHound's answer about it could not be read")
    return nodes


def check_against_graph(api: Any, collection: Collection) -> None:
    """Step 3: the domain SID and the GUID objects bound to what BloodHound already holds.
    Values reach the queries only after their strict patterns (domain names are checked by the
    inventory, SIDs and GUIDs here)."""
    domain, sid = collection.domain, collection.sid
    # every Domain node, collected or known only through a trust: either binds a name to a SID
    held = _ask(api, f"MATCH (d:Domain) WHERE d.name = '{domain}' OR d.objectid = '{sid}' RETURN d LIMIT 10")
    for node in held.values():
        props = node.get("properties") if isinstance(node, dict) and isinstance(node.get("properties"), dict) else {}
        name, objectid = str(props.get("name", "")).upper(), str(node.get("objectId") or "").upper()
        if (name == domain) != (objectid == sid):
            raise CollectionRefused(
                "its domain SID is not the one BloodHound holds for this domain (a domain keeps "
                "its SID; if it was rebuilt, clear the old one's data in BloodHound first)"
            )
    for start in range(0, len(collection.guids), LOOKUP_CHUNK):
        chunk = ", ".join(f"'{g}'" for g in collection.guids[start : start + LOOKUP_CHUNK])
        # a node with no domain yet (a reference only) is not this domain's either
        if _ask(api, f"MATCH (n:Base) WHERE n.objectid IN [{chunk}] AND coalesce(n.domain, '') <> '{domain}' "
                     "RETURN n LIMIT 1"):  # fmt: skip
            raise CollectionRefused("it names an object BloodHound holds for another domain")
    for target_sid, target_name in collection.trusts:  # a trust sets the name of the domain node it names
        for node in _ask(api, f"MATCH (d:Domain) WHERE d.objectid = '{target_sid}' RETURN d LIMIT 1").values():
            props = (
                node.get("properties") if isinstance(node, dict) and isinstance(node.get("properties"), dict) else {}
            )
            if str(props.get("name", "")).upper() not in {"", target_name}:
                raise CollectionRefused("a trust in it would rename a domain BloodHound holds")


def rebuild(collection: Collection) -> bytes:
    """Step 4: a fresh zip of the checked documents, for BloodHound."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for kind, document in collection.documents.items():
            bundle.writestr(f"posture_{kind}.json", json.dumps(document, separators=(",", ":")))
    return buffer.getvalue()
