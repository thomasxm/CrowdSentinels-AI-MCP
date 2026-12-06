"""Which detection rules fit the data in an index (suggest_rules_for_data).

2026-12-05, live range: on winlogbeat-* (Sysmon, Security, PowerShell) the tool offered 15
Security/System rules and 5 PowerShell rules, and no process-creation, registry, DNS or network rule,
although the planted attack was all in Sysmon events 1, 3, 13 and 22. Three causes: the Sysmon
channel mapped only to the 12-rule `sysmon` category (1,504 process-creation rules were never
offered); rules were taken in list order; and the list was cut at 20, the first categories filling it.
22 Windows rules ran and none fired.

Now:
1. Event types are counted over the whole index (aggregations), not in the first documents.
2. Sysmon event ids map to the rule categories for those events (1 -> process_creation,
   13 -> registry, 22 -> dns_query, ...), and Security 4688 to process_creation.
3. Within a category, a rule ranks by the programs it names that ran here: the share of its
   programs that ran, weighted toward programs few rules name (bitsadmin.exe before powershell.exe).
   A rule whose programs never ran here goes last.
4. The list is shared out across categories in turn, so no category crowds out the rest.

Ranking by the programs a rule names was not enough: on the range's last 24 hours, 49 of 1,660
candidate Windows rules fire, and the best static ranking put 8 of them in its top 100 (19 of the 49
name no program at all). So the candidates are also test-run (count_rule_hits): one count-only
search per rule, 50 to a multi-search request, inside a time budget and stopping when Elasticsearch
is under memory pressure. Rules that fire come first, with their hit counts.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from src.clients.common.lucene_bounds import query_string_clause
from src.utils import sanitize_ip_field_wildcards

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SYSMON_EVENT_LOG_SOURCES = {
    "1": "process_creation", "3": "network_connection", "6": "driver_load", "7": "image_load",
    "8": "create_remote_thread", "9": "raw_access_thread", "10": "process_access", "11": "file",
    "12": "registry", "13": "registry", "14": "registry", "15": "create_stream_hash", "17": "pipe_created",
    "18": "pipe_created", "19": "wmi_event", "20": "wmi_event", "21": "wmi_event", "22": "dns_query",
    "23": "file", "25": "process_tampering", "26": "file",
}  # fmt: skip
SECURITY_EVENT_LOG_SOURCES = {"4688": "process_creation"}
# Channels whose rules sit in a category the channel name does not give away
EXTRA_CHANNEL_LOG_SOURCES = {
    "Windows PowerShell": "powershell",
    "Microsoft-Windows-Bits-Client/Operational": "builtin",
    "Microsoft-Windows-Windows Defender/Operational": "builtin",
}
MAX_SUGGESTED = 40  # compact entries (id, name, category, tactics): well under the response cap

_PROGRAM_FIELDS = (
    "process.name", "process.executable", "process.parent.executable", "process.parent.name",
    "winlog.event_data.Image", "winlog.event_data.ParentImage", "winlog.event_data.NewProcessName",
)  # fmt: skip
_PROFILE_FIELDS = {
    "channels": "winlog.channel",
    "event_codes": "event.code",
    "providers": "event.provider",
    "modules": "event.module",
    "agent_types": "agent.type",
}
_PROGRAM = re.compile(r"[\w-]+\.exe\b")
_NOT = re.compile(r"\b(?:NOT|not)\s+")
_NEGATED_FIELD = re.compile(r"[\w.@-]+\s*(?::|==|\bin\b|\bin~)\s*")
_NEGATED_TERM = re.compile(r'"(?:\\.|[^"\\])*"|[^\s()]+')
_FORM = re.compile(r"_(?:lucene|eql|esql)$")


def _close_paren(text: str, start: int) -> int:
    """The index after the parenthesis that closes the one at `start` (or the end of the text)."""
    depth = 0
    for k in range(start, len(text)):
        depth += {"(": 1, ")": -1}.get(text[k], 0)
        if depth == 0:
            return k + 1
    return len(text)


def without_negations(query: str) -> str:
    """The query without its negated parts (NOT x, not field : (...), NOT (...)): programs a rule
    excludes are not programs it looks for."""
    out, i = [], 0
    while (m := _NOT.search(query, i)) is not None:
        out.append(query[i : m.start()])
        j = m.end()
        field = _NEGATED_FIELD.match(query, j)
        j = field.end() if field else j
        if j < len(query) and query[j] == "(":
            i = _close_paren(query, j)
        else:
            term = _NEGATED_TERM.match(query, j)
            i = term.end() if term else j
    out.append(query[i:])
    return "".join(out)


def aggregatable(field: str, available: set[str]) -> str | None:
    """The name to aggregate `field` on: its .keyword subfield when it has one (a text field)."""
    if f"{field}.keyword" in available:
        return f"{field}.keyword"
    return field if field in available else None


def profile_aggs(available: set[str]) -> dict:
    """Aggregations that count the index's event types and the programs that ran, whole index."""
    aggs: dict = {}
    for key, field in _PROFILE_FIELDS.items():
        name = aggregatable(field, available)
        if name:
            aggs[key] = {"terms": {"field": name, "size": 50}}
    channel, code = aggregatable("winlog.channel", available), aggregatable("event.code", available)
    if channel and code:
        aggs["sysmon_codes"] = {
            "filter": {"term": {channel: SYSMON_CHANNEL}},
            "aggs": {"codes": {"terms": {"field": code, "size": 50}}},
        }
        aggs["security_codes"] = {
            "filter": {"term": {channel: "Security"}},
            "aggs": {"codes": {"terms": {"field": code, "size": 100}}},
        }
    for i, field in enumerate(_PROGRAM_FIELDS):
        name = aggregatable(field, available)
        if name:
            aggs[f"programs_{i}"] = {"terms": {"field": name, "size": 500}}
    return aggs


def _buckets(agg: dict | None) -> dict[str, int]:
    return {str(b["key"]): b["doc_count"] for b in (agg or {}).get("buckets", [])}


def profile_from_aggs(aggs: dict) -> dict:
    """The profile the aggregations give: counts per channel, code, provider, module, agent type,
    Sysmon and Security event id, and the set of programs (file names, lower case) that ran."""
    profile = {key: _buckets(aggs.get(key)) for key in _PROFILE_FIELDS if key in aggs}
    for key in ("sysmon_codes", "security_codes"):
        if key in aggs:
            profile[key] = _buckets(aggs[key].get("codes"))
    programs = set()
    for key, agg in aggs.items():
        if key.startswith("programs_"):
            programs.update(program_name(value) for value in _buckets(agg))
    profile["programs"] = {p for p in programs if p}
    return profile


def program_name(value: str) -> str:
    """'C:\\Windows\\System32\\bitsadmin.exe' or '/usr/bin/curl' -> 'bitsadmin.exe' / 'curl'."""
    return re.split(r"[\\/]", str(value).strip())[-1].lower()


def extra_log_sources(profile: dict) -> dict[str, int]:
    """Rule categories (with event counts) for the event types the data has, beyond the
    channel-level ones: each Sysmon event id's category, Security 4688, and the extra channels."""
    counts: dict[str, int] = {}
    for code, n in (profile.get("sysmon_codes") or {}).items():
        if code in SYSMON_EVENT_LOG_SOURCES:
            source = SYSMON_EVENT_LOG_SOURCES[code]
            counts[source] = counts.get(source, 0) + n
    for code, n in (profile.get("security_codes") or {}).items():
        if code in SECURITY_EVENT_LOG_SOURCES:
            source = SECURITY_EVENT_LOG_SOURCES[code]
            counts[source] = counts.get(source, 0) + n
    for channel, n in (profile.get("channels") or {}).items():
        if channel in EXTRA_CHANNEL_LOG_SOURCES:
            source = EXTRA_CHANNEL_LOG_SOURCES[channel]
            counts[source] = counts.get(source, 0) + n
    return counts


def rank_rules(rules: list, programs: set[str]) -> list[tuple]:
    """(rule, programs of the rule that ran here), best fit first. A rule's score is the share of
    the programs it names that ran here, times the sum over those of 1 / (rules naming it). Rules
    naming no program keep their place after the fits; rules whose programs never ran go last."""
    named = [set(_PROGRAM.findall(without_negations(rule.query).lower())) for rule in rules]
    naming: dict[str, int] = {}
    for names in named:
        for name in names:
            naming[name] = naming.get(name, 0) + 1
    scored = []
    for i, (rule, names) in enumerate(zip(rules, named, strict=True)):
        ran = names & programs
        if ran:
            score = len(ran) / len(names) * sum(1 / naming[p] for p in ran)
            scored.append(((0, -score, i), rule, sorted(ran)))
        else:
            scored.append(((1 if not names else 2, 0, i), rule, []))
    scored.sort(key=lambda item: item[0])
    return [(rule, ran) for _, rule, ran in scored]


MAX_FIRED = 50  # rules that fired, listed with their hit counts (fewest hits first: the specific ones)


def base_id(rule_id: str) -> str:
    """A rule's id without its form (_lucene / _eql / _esql)."""
    return _FORM.sub("", rule_id)


def suggestion_entry(rule, ran: list[str] | None = None, hits: int | None = None) -> dict:
    """One compact suggestion: id, name, category, tactics, the programs it fits, its hits."""
    entry = {
        "rule_id": rule.rule_id,
        "name": rule.display_name,
        "log_source": rule.log_source,
        "mitre_tactics": sorted(rule.mitre_tactics),
    }
    if ran:
        entry["fits_programs"] = ran[:5]
    if hits is not None:
        entry["hits"] = hits
    return entry


def one_form_each(ranked: list[tuple]) -> list[tuple]:
    """A rule ships as Lucene and as EQL (same name, _lucene/_eql): keep the better-ranked form."""
    seen: set[str] = set()
    out = []
    for rule, ran in ranked:
        base = _FORM.sub("", rule.rule_id)
        if base not in seen:
            seen.add(base)
            out.append((rule, ran))
    return out


def share_out(groups: list[list], per_group: int, total: int = MAX_SUGGESTED) -> list:
    """Items from each group in turn (the first of each, then the second, ...), at most
    `per_group` from a group and `total` in all."""
    out: list = []
    for depth in range(max(per_group, 0)):
        for group in groups:
            if depth < len(group) and len(out) < total:
                out.append(group[depth])
    return out


SWEEP_CHUNK = 25  # count-only searches per multi-search request
SWEEP_CONCURRENCY = 4  # searches Elasticsearch runs at once for one request
SWEEP_SECONDS = 90.0  # time budget for test-running the candidates
SWEEP_SEARCH_TIMEOUT = "5s"  # per search: a slow rule is cut off, not waited for
SWEEP_REQUEST_SECONDS = 60  # per request (25 searches, 4 at a time, at most 5 s each); never retried


EQL_WORKERS = 4  # EQL rules test-run at once (EQL cannot go into a multi-search)
EQL_COUNT_SIZE = 50  # events an EQL test run asks for: enough to count a specific rule's hits
EQL_REQUEST_SECONDS = 15  # per EQL test search; never retried (the client default retries 3 times)
MAX_FIRED_NOT_LISTED = 60  # ids of fired rules past MAX_FIRED (the response stays under its size cap)
_SKIPPED = object()  # an EQL rule not run: the time budget ran out before its turn


def testable_forms(rules: list, by_id: dict) -> list:
    """The form of each rule to test-run: its Lucene form (batched), else its EQL form. Many Sigma
    rules have no Lucene form (the conversion failed): on the range 25 of the 49 Windows rules that
    fire were EQL-only (bitsadmin download, reg add Run key, schtasks creation)."""
    out = []
    for rule in rules:
        if rule.rule_type == "lucene":
            out.append(rule)
            continue
        twin = by_id.get(_FORM.sub("", rule.rule_id) + "_lucene")
        if twin is not None:
            out.append(twin)
        elif rule.rule_type == "eql":
            out.append(rule)
    return out


def _eql_hits(search_client, rule, index: str, timeframe_minutes: int | None, deadline: float):
    """Events an EQL rule matches (up to EQL_COUNT_SIZE), 0 when its fields are not here, None on
    an error, _SKIPPED when the time budget ran out before its turn. eql_search resolves the
    rule's fields and retries once on "Unknown column"; the request has its own timeout, no retry."""
    if time.monotonic() >= deadline:
        return _SKIPPED
    try:
        result = search_client.eql_search(
            index=index,
            query=rule.query,
            size=EQL_COUNT_SIZE,
            start_time=f"now-{timeframe_minutes}m" if timeframe_minutes else None,
            transport_options={"request_timeout": EQL_REQUEST_SECONDS, "retry_on_timeout": False},
        )
    except Exception:  # noqa: BLE001 - counted as an error, the rest go on
        return None
    if result.get("not_applicable"):
        return 0
    return int(result.get("total_hits") or 0)


def _msearch(client, index: str, lines: list[dict]) -> dict:
    """One multi-search with its own timeout and no retry: the client's default (10 s, retried on
    timeout) cut a 50-search request off on the range and then sent it again."""
    options = getattr(client, "options", None)
    if callable(options):  # elasticsearch-py 8
        return options(request_timeout=SWEEP_REQUEST_SECONDS, retry_on_timeout=False).msearch(
            body=lines, index=index, max_concurrent_searches=SWEEP_CONCURRENCY
        )
    params = {"max_concurrent_searches": SWEEP_CONCURRENCY, "request_timeout": SWEEP_REQUEST_SECONDS}
    return client.msearch(body=lines, index=index, params=params)  # opensearch-py


def _count_body(rule, index: str, mapper, fields: tuple[set[str], set[str]], window: list[dict]) -> dict | None:
    """The count-only search for one rule on this index, or None when its fields are not here.
    `fields` = (the index's fields, the same plus their .keyword subfields)."""
    available, searchable = fields
    query = rule.query
    if available and mapper is not None:
        try:
            counts = mapper.get_query_field_counts(index, query, available)
        except Exception:  # noqa: BLE001 - name-only rewrite without counts
            counts = None
        adapted = mapper.adapt_lucene(query, available, counts or None)
        if adapted["not_applicable"]:
            return None
        query = adapted["query"]
    clause = query_string_clause(sanitize_ip_field_wildcards(query), searchable)
    return {
        "size": 0,
        "track_total_hits": True,
        "timeout": SWEEP_SEARCH_TIMEOUT,
        "query": {"bool": {"must": [clause], "filter": window}},
    }


def _count_lucene(search_client, rules, index, window, run: dict, deadline, pressure, budget_seconds) -> None:
    """The Lucene rules, 25 to a multi-search; results into `run`. A search that failed or timed
    out is an error and stays untested (2026-12-06 review: it used to count as tested, silent)."""
    mapper = getattr(search_client, "field_mapper", None)
    available = mapper.get_index_fields(index) if mapper is not None else set()
    searchable = mapper.get_searchable_fields(index) if mapper is not None else set()
    failed_in_a_row = 0
    for start in range(0, len(rules), SWEEP_CHUNK):
        if time.monotonic() >= deadline:
            run["stopped"] = f"time budget of {budget_seconds:.0f} s used"
        run["stopped"] = run["stopped"] or pressure()
        if run["stopped"]:
            return
        lines, ids = [], []
        for rule in rules[start : start + SWEEP_CHUNK]:
            body = _count_body(rule, index, mapper, (available, searchable), window)
            if body is None:
                run["tested_ids"].append(rule.rule_id)  # its fields are not here: settled
            else:
                lines += [{}, body]
                ids.append(rule.rule_id)
        if not lines:
            continue
        try:
            responses = _msearch(search_client.client, index, lines).get("responses", [])
            failed_in_a_row = 0
        except Exception as exc:  # noqa: BLE001 - this batch stays untested; two in a row stop the run
            run["errors"] += len(ids)
            failed_in_a_row += 1
            if failed_in_a_row >= 2:
                run["stopped"] = f"two test batches failed in a row: {type(exc).__name__}: {str(exc)[:120]}"
                return
            continue
        for rule_id, response in zip(ids, responses, strict=False):
            if "error" in response or response.get("timed_out"):
                run["errors"] += 1
                continue
            run["tested_ids"].append(rule_id)
            total = ((response.get("hits") or {}).get("total") or {}).get("value", 0)
            if total:
                run["hits"][rule_id] = int(total)


def _count_eql(search_client, rules, index, timeframe_minutes, run: dict, deadline, pressure, budget_seconds):
    """The EQL rules, EQL_WORKERS at a time; each checks the time budget before it runs."""
    with ThreadPoolExecutor(max_workers=EQL_WORKERS) as pool:
        for start in range(0, len(rules), EQL_WORKERS * 5):
            run["stopped"] = run["stopped"] or pressure()
            if run["stopped"]:
                return
            chunk = rules[start : start + EQL_WORKERS * 5]
            counts = pool.map(lambda rule: _eql_hits(search_client, rule, index, timeframe_minutes, deadline), chunk)
            for rule, n in zip(chunk, counts, strict=True):
                if n is _SKIPPED:
                    run["stopped"] = f"time budget of {budget_seconds:.0f} s used"
                elif n is None:
                    run["errors"] += 1
                else:
                    run["tested_ids"].append(rule.rule_id)
                    if n:
                        run["hits"][rule.rule_id] = n


def count_rule_hits(
    search_client,
    rules: list,
    index: str,
    timeframe_minutes: int | None = None,
    pressure: Callable[[], str | None] = lambda: None,
    budget_seconds: float = SWEEP_SECONDS,
) -> dict:
    """Test-run rules on an index: {"hits": {rule_id: n}, "tested", "tested_ids" (rules with a
    settled result: ran, or their fields are not here), "of", "errors", "stopped" (why it stopped
    early, or None)}. Lucene rules first (batched), then EQL-only ones. `pressure` says when
    Elasticsearch is struggling."""
    window = [{"range": {"@timestamp": {"gte": f"now-{timeframe_minutes}m"}}}] if timeframe_minutes else []
    run: dict = {"hits": {}, "tested_ids": [], "errors": 0, "stopped": None}
    deadline = time.monotonic() + budget_seconds
    eql = [rule for rule in rules if rule.rule_type == "eql"]
    lucene = [rule for rule in rules if rule.rule_type != "eql"]
    _count_lucene(search_client, lucene, index, window, run, deadline, pressure, budget_seconds)
    if not run["stopped"]:
        _count_eql(search_client, eql, index, timeframe_minutes, run, deadline, pressure, budget_seconds)
    return {**run, "tested": len(run["tested_ids"]), "of": len(rules)}
