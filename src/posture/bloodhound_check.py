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
how trusts look, and it cannot set another domain's properties. What posture cannot rule out
without refusing real multi-domain data: such references feed BloodHound's own analysis (a forged
membership of another domain's principal in this domain's Tier Zero group makes it Tier Zero too),
and the first collection of a domain BloodHound knows nothing of fixes its SID there. Collect from
hosts trusted as BloodHound's own collectors are. What DCOnly never collects (sessions, local
groups and names, user rights) is refused; GPO-set local groups reach the domain's own computers
only; forest-wide objects a child domain's collection names the forest root for are left out.
"""

from __future__ import annotations

import io
import json
import re
import resource
import signal
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # all files together, as read (Python objects are bigger)
# the check runs in a child process with these limits: Python objects outgrow the JSON they come
# from (a users file of nothing but `{}` takes ~27 times its size), so the byte cap alone would let a
# zip of a few hundred KB take the controller's memory
CHECK_MEMORY = 3 << 30
CHECK_TIMEOUT = 300
# what reaches BloodHound as queries: one per distinct trust target, one per LOOKUP_CHUNK distinct GUIDs (a
# large real domain has a few dozen trusts and tens of thousands of GUID-named objects)
MAX_TRUSTS = 100
MAX_GUIDS = 200_000
MAX_SUMMARY_BYTES = 32 << 20  # the child's summary (200,000 GUIDs take ~8 MB)
# SharpHound CE's output files (SharpHoundCommon DataType): <timestamp>_<type>.json
TYPES = ("users", "groups", "computers", "domains", "gpos", "ous", "containers", "rootcas", "aiacas",
         "ntauthstores", "enterprisecas", "certtemplates", "issuancepolicies", "sites", "siteservers",
         "sitesubnets")  # fmt: skip
SID_TYPES = frozenset({"users", "groups", "computers"})
_MEMBER = re.compile(rf"[0-9]{{8,20}}_({'|'.join(TYPES)})\.json")
_DOMAIN_SID = re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")
_GUID = re.compile(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}")
_DNS = re.compile(r"[A-Z0-9](?:[A-Z0-9-]{0,62}[.])+[A-Z0-9-]{1,63}")
_CONFIGURATION = re.compile(r"(^|,)CN=CONFIGURATION,DC=")  # the configuration partition, its root included
_WELL_KNOWN_RID = re.compile(r"[0-9]{1,10}(?:-[0-9]{1,10}){0,3}")  # the part after S-1- of a well-known SID
_NETBIOS = re.compile(r"[A-Z0-9][A-Z0-9-]{0,14}")  # a downlevel trust names its target so
# forest-wide objects (the configuration partition): a child domain's collection names the forest
# root for them; they are left out of its upload (the root's own collection brings them)
CONFIG_TYPES = frozenset({"certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores", "issuancepolicies",
                          "sites", "siteservers", "sitesubnets"})  # fmt: skip
# what DCOnly never collects (sessions, local groups and names, user rights): refused when not empty
NOT_DCONLY = ("Sessions", "PrivilegedSessions", "RegistrySessions", "NtlmSessions", "LocalGroups", "LocalNames",
              "UserRights")  # fmt: skip
LOOKUP_CHUNK = 200
# fields posture checks: BloodHound's reader (Go) matches field names in any letter case, so a key
# that is one of these in another spelling would be read as it while posture's check missed it
CHECKED_FIELDS = ("ObjectIdentifier", "Properties", "DomainSID", "Trusts", "TargetDomainSid", "TargetDomainName",
                  "GPOChanges", "AffectedComputers", "Results", "Collected", *NOT_DCONLY)  # fmt: skip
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
    left_out: int = 0  # forest-wide objects naming another domain (the forest root)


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


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > 300:  # beyond a float64, which BloodHound's reader turns numbers into
        raise CollectionRefused("it holds a number BloodHound's reader refuses")
    return int(text)


def _finite(text: str) -> float:
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise CollectionRefused("it holds a number BloodHound's reader refuses")
    return value


def _spelled(value: Any) -> bool:
    """Every key, at every level but inside Properties (a map BloodHound keeps as it is), that is a
    checked field in some letter case is spelled exactly so (BloodHound's reader folds case).
    A loop, not recursion: a deep object is judged, never a crash."""
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, dict):
            for key, child in current.items():
                if _CANONICAL.get(key.casefold(), key) != key:
                    return False
                if key != "Properties":
                    pending.append(child)
    return True


def _empty(value: Any) -> bool:
    """A list with nothing in it, or SharpHound's {Collected, Results} with no results."""
    if value is None or value == []:
        return True
    return isinstance(value, dict) and value.get("Results") in (None, [])


def _members(bundle: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    members: dict[str, zipfile.ZipInfo] = {}
    for info in bundle.infolist():
        match = _MEMBER.fullmatch(info.filename)
        if not match or match.group(1) in members:
            raise CollectionRefused("it holds a file that is not one of SharpHound's (or one twice)")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):  # what SharpHound writes
            raise CollectionRefused("it is compressed in a way SharpHound does not write")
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
    document = json.loads(raw, object_pairs_hook=_no_repeats, parse_constant=_no_constant, parse_float=_finite,
                          parse_int=_bounded_int)  # fmt: skip
    if not isinstance(document, dict) or set(document) != {"data", "meta"}:
        raise CollectionRefused(f"its {kind} file is not SharpHound's shape")
    meta, data = document["meta"], document["data"]
    if not isinstance(meta, dict) or meta.get("type") != kind or not isinstance(data, list):
        raise CollectionRefused(f"its {kind} file is not SharpHound's shape")
    return document


def _gpo_changes(item: dict[str, Any], sid: str) -> bool:
    """GPO-set local groups (domain and OU objects) reach computers of the collected domain only."""
    changes = item.get("GPOChanges")
    if changes is None:
        return True
    affected = changes.get("AffectedComputers", []) if isinstance(changes, dict) else None
    return isinstance(affected, list) and all(
        isinstance(c, dict) and (_as_written(c.get("ObjectIdentifier")) or "").startswith(f"{sid}-") for c in affected
    )


def _as_written(value: Any) -> str | None:
    """`value` when it is ASCII text already in upper case (as SharpHound writes SIDs, GUIDs and
    domain names), else None. What is checked is then exactly what is sent: BloodHound upper-cases
    only some fields (a lower-case domainsid or domain would be stored as sent, on another
    domain's node too), and Python's upper() turns ligatures and ß into plain letters (ﬁ -> FI)
    where BloodHound's Go strings.ToUpper keeps them."""
    return value if isinstance(value, str) and value.isascii() and value == value.upper() else None


def _root_well_known(identifier: str, props: dict[str, Any], collection: Collection) -> bool:
    """A well-known principal SharpHound names by the forest root in a child domain's collection:
    the root's Enterprise Domain Controllers group (GetEnterpriseDCGroups), and the principals the
    configuration partition's ACLs name (Authenticated Users, Everyone, BUILTIN groups), each
    `<ROOT>-S-1-...` with the root as its domain. Left out, not uploaded: another domain's."""
    root, marker, rest = identifier.partition("-S-1-")
    return (
        bool(marker)
        and _WELL_KNOWN_RID.fullmatch(rest) is not None
        and not rest.startswith("5-21-")  # a domain SID's principals are never well-known ones
        and _DNS.fullmatch(root) is not None
        and root != collection.domain
        and _as_written(props.get("domain")) == root
    )


def _judge(item: Any, kind: str, collection: Collection) -> str:
    """keep, leave_out (a forest-wide object naming another domain) or refuse."""
    if not isinstance(item, dict) or not _spelled(item) or not isinstance(item.get("ObjectIdentifier"), str):
        return "refuse"
    if not isinstance(item.get("Properties"), dict) or not all(_empty(item.get(k)) for k in NOT_DCONLY):
        return "refuse"  # SharpHound always writes Properties; DCOnly never writes the others
    if not _gpo_changes(item, collection.sid):
        return "refuse"
    identifier, props = _as_written(item["ObjectIdentifier"]), item["Properties"]
    if identifier is None:
        return "refuse"
    stated = [(props.get("domain"), collection.domain), (props.get("domainsid"), collection.sid),
              (item.get("DomainSID"), collection.sid)]  # fmt: skip
    if any(value is not None and _as_written(value) != expected for value, expected in stated):
        forest_wide = kind in CONFIG_TYPES or bool(
            _CONFIGURATION.search(str(props.get("distinguishedname", "")).upper())
        )
        if forest_wide and _GUID.fullmatch(identifier):
            return "leave_out"
        return "leave_out" if kind in SID_TYPES and _root_well_known(identifier, props, collection) else "refuse"
    if kind == "domains":
        return "keep" if identifier == collection.sid else "refuse"
    if kind in SID_TYPES:
        return "keep" if identifier.startswith((f"{collection.sid}-", f"{collection.domain}-S-1-")) else "refuse"
    if not _GUID.fullmatch(identifier) or (props.get("domain") is None and props.get("domainsid") is None):
        return "refuse"
    collection.guids.append(identifier)  # made distinct at the end of parse_collection
    return "keep"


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
    sid = _as_written(domains[0].get("ObjectIdentifier")) or ""
    if _as_written(props.get("name")) != domain or not _DOMAIN_SID.fullmatch(sid):
        raise CollectionRefused("it describes another domain")
    collection = Collection(domain, sid, documents)
    trusts = _trusts(domains[0], collection)
    if trusts != domains[0].get("Trusts", []):  # exact copies dropped: BloodHound ingests each entry once
        documents = {**documents, "domains": {**documents["domains"], "data": [{**domains[0], "Trusts": trusts}]}}
    for kind, document in documents.items():
        kept = []
        for item in document["data"]:
            verdict = _judge(item, kind, collection)
            if verdict == "refuse":
                raise CollectionRefused(f"its {kind} file holds objects of another domain")
            if verdict == "keep":
                kept.append(item)
        collection.left_out += len(document["data"]) - len(kept)
        collection.documents[kind] = {"data": kept, "meta": {**document["meta"], "count": len(kept)}}
        collection.objects += len(kept)
    collection.guids = list(dict.fromkeys(collection.guids))
    if len(collection.guids) > MAX_GUIDS:
        raise CollectionRefused(f"it names more than {MAX_GUIDS} distinct objects by GUID")
    return collection


def _trusts(domain: dict[str, Any], collection: Collection) -> list[dict[str, Any]]:
    """A domain's trusts name and SID other domains' nodes in BloodHound: each must be a plain
    trust entry, its target another domain by a domain SID and a DNS name. Returns the entries
    with exact copies dropped (AD replication-conflict copies can list one twice); two different
    entries for one target are both kept, so neither direction or filtering setting is hidden."""
    trusts = domain.get("Trusts", [])
    if not isinstance(trusts, list):
        raise CollectionRefused("its domain's trusts are not SharpHound's shape")
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    copies: set[str] = set()
    for trust in trusts:
        if not isinstance(trust, dict) or not _spelled(trust):
            raise CollectionRefused("its domain's trusts are not SharpHound's shape")
        target_sid = _as_written(trust.get("TargetDomainSid")) or ""
        target_name = _as_written(trust.get("TargetDomainName")) or ""
        plain_name = (_DNS.fullmatch(target_name) and len(target_name) <= 253) or _NETBIOS.fullmatch(target_name)
        if not _DOMAIN_SID.fullmatch(target_sid) or not plain_name:
            raise CollectionRefused("a trust in it names no plain domain")
        if target_sid == collection.sid or target_name == collection.domain:
            raise CollectionRefused("a trust in it names the collected domain itself")
        exact = json.dumps(trust, sort_keys=True)
        if exact in copies:
            continue
        copies.add(exact)
        unique.append(trust)
        if len(unique) > MAX_TRUSTS:
            raise CollectionRefused(f"it names more than {MAX_TRUSTS} trusts")
        if (target_sid, target_name) not in seen:  # one graph query per target
            seen.add((target_sid, target_name))
            collection.trusts.append((target_sid, target_name))
    return unique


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


def _node(node: Any) -> tuple[str, str]:
    """(name, object id) of a node BloodHound returned; a node of another shape is a refusal (it
    could hide the binding being checked)."""
    if not isinstance(node, dict):
        raise CollectionRefused("BloodHound's answer about it could not be read")
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return _held_text(props.get("name")), _held_text(node.get("objectId"))


def _held_text(value: Any) -> str:
    """A value BloodHound holds, compared exactly as held (its SharpHound nodes are upper-case): a
    lookalike (ﬁNANCE.EXAMPLE) or another case never compares equal to the plain name."""
    return "" if value in (None, "") else str(value)


def check_against_graph(api: Any, collection: Collection) -> None:
    """Step 3: the domain SID and the GUID objects bound to what BloodHound already holds.
    Values reach the queries only after their strict patterns (domain names are checked by the
    inventory, SIDs and GUIDs here)."""
    domain, sid = collection.domain, collection.sid
    # every Domain node, collected or known only through a trust: either binds a name to a SID
    held = _ask(api, f"MATCH (d:Domain) WHERE d.name = '{domain}' OR d.objectid = '{sid}' RETURN d LIMIT 10")
    for node in held.values():
        name, objectid = _node(node)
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
    for target_sid, target_name in collection.trusts:  # a trust binds a name and a SID on the node it names
        found = _ask(api, f"MATCH (d:Domain) WHERE d.objectid = '{target_sid}' OR d.name = '{target_name}' "
                          "RETURN d LIMIT 10")  # fmt: skip
        for node in found.values():
            name, objectid = _node(node)
            if (objectid == target_sid and name not in {"", target_name}) or (
                name == target_name and objectid != target_sid
            ):
                raise CollectionRefused("a trust in it names a domain BloodHound holds under another name or SID")


def rebuild(collection: Collection) -> bytes:
    """Step 4: a fresh zip of the checked documents, for BloodHound: UTF-8 as SharpHound writes it
    (escaping would grow non-ASCII text up to six times), no larger unpacked than posture reads."""
    buffer, total = io.BytesIO(), 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for kind, document in collection.documents.items():
            try:
                text = json.dumps(document, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode()
            except UnicodeEncodeError:
                raise CollectionRefused(f"its {kind} file holds text that is not valid Unicode") from None
            total += len(text)
            if total > MAX_UNCOMPRESSED_BYTES:
                raise CollectionRefused(f"rebuilt, it would unpack to more than {MAX_UNCOMPRESSED_BYTES} bytes")
            bundle.writestr(f"posture_{kind}.json", text)
    return buffer.getvalue()


def _cap(kind: int, want: int) -> None:
    """Soft and hard limit `want`, or the lower hard limit the controller already runs under."""
    _, hard = resource.getrlimit(kind)
    value = want if hard == resource.RLIM_INFINITY else min(want, hard)
    resource.setrlimit(kind, (value, value))


def _limit(memory: int, seconds: int) -> None:
    """Set by the child itself, first thing (no preexec_fn: posture may run inside the MCP server's
    threads, where a fork-time callback is unsafe)."""
    _cap(resource.RLIMIT_AS, memory)
    _cap(resource.RLIMIT_CPU, max(1, seconds))
    _cap(resource.RLIMIT_CORE, 0)  # a crash never writes the directory data to a core file


_REFUSED, _NO_MEMORY = 3, 4
_CHILD = (
    "import json, sys; from pathlib import Path\n"
    "from src.posture.bloodhound_check import CollectionRefused, _limit, parse_collection, rebuild\n"
    "_limit(int(sys.argv[5]), int(sys.argv[6]))\n"
    "try:\n"
    "    c = parse_collection(Path(sys.argv[1]).read_bytes(), sys.argv[2])\n"
    "    Path(sys.argv[3]).write_bytes(rebuild(c))\n"
    "except CollectionRefused as exc:\n"
    "    sys.stderr.write(str(exc)[:300]); sys.exit(3)\n"
    "except MemoryError:\n"
    "    sys.exit(4)\n"
    "Path(sys.argv[4]).write_text(json.dumps({'domain': c.domain, 'sid': c.sid, 'guids': c.guids, "
    "'trusts': c.trusts, 'objects': c.objects, 'left_out': c.left_out}))\n"
)


def check_isolated(data: bytes, domain: str) -> tuple[Collection, bytes]:
    """Steps 1, 2 and 4 in a child process (memory, CPU and wall-clock limits; `-I`: no
    environment, user site or working directory on its import path): (the collection without its
    documents, which is what check_against_graph reads; the rebuilt zip). Raises CollectionRefused."""
    try:
        with tempfile.TemporaryDirectory(prefix="posture-bh-check-") as scratch:
            work = Path(scratch)
            (work / "in.zip").write_bytes(data)
            done = _run_check(work, domain)
            summary = work / "out.json"
            if summary.stat().st_size > MAX_SUMMARY_BYTES:
                raise CollectionRefused(f"its check summary is larger than {MAX_SUMMARY_BYTES} bytes")
            if (work / "out.zip").stat().st_size > MAX_UNCOMPRESSED_BYTES:
                raise CollectionRefused(f"rebuilt, it is larger than {MAX_UNCOMPRESSED_BYTES} bytes")
            found = json.loads(summary.read_text(encoding="utf-8"))
            return _checked(found, domain), (work / "out.zip").read_bytes()
    except CollectionRefused:
        raise
    except OSError as exc:  # the temporary folder (full, or not writable): no row of another host is lost
        raise CollectionRefused(f"it could not be checked (temporary folder: {exc.strerror or 'error'})") from None
    except ValueError:
        raise CollectionRefused("its check gave an answer posture cannot use") from None


def _run_check(work: Path, domain: str) -> subprocess.CompletedProcess[bytes]:
    args = [str(work / n) for n in ("in.zip", "out.zip", "out.json")]
    try:
        done = subprocess.run(  # noqa: S603 - posture's own interpreter and module, fixed arguments
            [sys.executable, "-I", "-c", _CHILD, args[0], domain, args[1], args[2], str(CHECK_MEMORY),
             str(int(CHECK_TIMEOUT))], cwd=work,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, timeout=CHECK_TIMEOUT, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise CollectionRefused("checking it took too long") from None
    except (OSError, subprocess.SubprocessError):
        raise CollectionRefused("it could not be checked (the check did not start)") from None
    if done.returncode == _REFUSED:  # posture's own reason (no host text in it)
        reason = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no reason given"]
        raise CollectionRefused(reason[0][:300])
    if done.returncode == _NO_MEMORY:
        raise CollectionRefused(f"checking it needs more memory than the check may use ({CHECK_MEMORY >> 20} MiB, "
                                "or the controller's lower limit)")  # fmt: skip
    if done.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
        raise CollectionRefused("checking it was stopped by its time or memory limit")
    if done.returncode != 0:
        raise CollectionRefused(f"it could not be checked (the check ended with {done.returncode})")
    return done


def _checked(found: Any, domain: str) -> Collection:
    """The child's summary, each value held to the pattern and the count it must have before it
    reaches a query (one query per trust, one per LOOKUP_CHUNK GUIDs)."""
    try:
        sid, guids, trusts = found["sid"], found["guids"], found["trusts"]
        sound = (found["domain"] == domain.upper() and _DNS.fullmatch(found["domain"]) is not None
                 and isinstance(sid, str) and _DOMAIN_SID.fullmatch(sid)
                 and isinstance(guids, list) and len(guids) <= MAX_GUIDS
                 and all(isinstance(g, str) and _GUID.fullmatch(g) for g in guids)
                 and isinstance(trusts, list) and len(trusts) <= MAX_TRUSTS
                 and all(isinstance(t, list) and len(t) == 2 and isinstance(t[0], str) and isinstance(t[1], str)
                         and _DOMAIN_SID.fullmatch(t[0]) and ((_DNS.fullmatch(t[1]) and len(t[1]) <= 253)
                                                         or _NETBIOS.fullmatch(t[1]))
                         for t in trusts)
                 and all(isinstance(found[k], int) and not isinstance(found[k], bool) and found[k] >= 0
                         for k in ("objects", "left_out")))  # fmt: skip
    except (KeyError, TypeError):
        sound = False
    if not sound:
        raise CollectionRefused("its check gave an answer posture cannot use")
    return Collection(found["domain"], sid, {}, list(dict.fromkeys(guids)),
                      list(dict.fromkeys((t[0], t[1]) for t in trusts)), found["objects"],
                      found["left_out"])  # fmt: skip
