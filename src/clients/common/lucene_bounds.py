"""A Lucene query's bare terms search a bounded list of text fields, never every field of the index.

2026-12-05: the Sigma rule win_alert_mimikatz_keywords is 20 `*word*` terms with no field name.
Sent as query_string with no `fields`, Elasticsearch expands each bare term over every field of the
index (819 in evtx-attack-samples): about 16,000 leading-wildcard queries. A 2 GB node ran out of
heap and restarted, and the search went on inside Elasticsearch after the client had given up.

A bare term now searches only the fields that hold an event's text (command lines, script blocks,
image and file paths, the message), at most MAX_BARE_FIELDS of them, with their `.keyword` subfields
so a term that spans several words ("dpapi::masterkey") still matches. Fielded clauses
(`event.code:15`) are untouched: query_string applies `fields` to bare terms only.
"""

from __future__ import annotations

import re

MAX_BARE_FIELDS = 32

# Field-name endings (lower case, separators removed) of fields that hold an event's text, most useful first
_CONTENT_LEAVES = (
    "message", "original", "commandline", "parentcommandline", "scriptblocktext", "image", "executable",
    "parentimage", "imageloaded", "targetfilename", "targetobject", "details", "servicefilename", "imagepath",
    "payload", "contextinfo", "args", "strings", "path", "scripttext", "hostapplication",
)  # fmt: skip
_RANK = {leaf: i for i, leaf in enumerate(_CONTENT_LEAVES)}

# Used when the index mapping could not be read: the common names of the same fields
DEFAULT_BARE_FIELDS = (
    "message", "event.original", "process.command_line", "process.parent.command_line", "process.executable",
    "powershell.file.script_block_text", "file.path", "winlog.event_data.CommandLine",
    "winlog.event_data.ParentCommandLine", "winlog.event_data.ScriptBlockText", "winlog.event_data.Image",
    "winlog.event_data.TargetFilename", "winlog.event_data.ImageLoaded", "winlog.event_data.ServiceFileName",
    "winlog.event_data.ImagePath", "winlog.event_data.Payload", "winlog.event_data.ContextInfo",
)  # fmt: skip

# A fielded clause: name:value, name:"phrase", name:(group), name:[range], name:{range}, name:/regex/
_FIELD_CLAUSE = re.compile(
    r"(?<![\w.@\\-])[A-Za-z_@][\w.@-]*(?<!\\):\s*"
    r'(?:"(?:\\.|[^"\\])*"|\((?:[^()]|\([^()]*\))*\)|\[[^\]]*\]|\{[^}]*\}|/(?:\\.|[^/\\])*/|(?:\\.|[^\s()])+)'
)
_OPERATORS = re.compile(r"\b(?:AND|OR|NOT|TO)\b|&&|\|\||[()!+\-]")


def has_bare_terms(query: str) -> bool:
    """True when the query has a term or phrase with no field name (it would search every field)."""
    if not isinstance(query, str):
        return False
    rest = _OPERATORS.sub(" ", _FIELD_CLAUSE.sub(" ", query)).split()
    return any(token != "*" for token in rest)  # a lone * means every document, not a term


def _leaf(field: str) -> str:
    return re.sub(r"[^a-z0-9]", "", field.rsplit(".", 1)[-1].lower())


def bare_term_fields(available_fields: set[str] | None) -> list[str]:
    """The text fields of this index a bare term searches, with their .keyword subfields, at most
    MAX_BARE_FIELDS. Without a mapping: DEFAULT_BARE_FIELDS (a missing field matches nothing)."""
    if not available_fields:
        return list(DEFAULT_BARE_FIELDS)
    base = sorted(
        (f for f in available_fields if not f.endswith(".keyword") and _leaf(f) in _RANK),
        key=lambda f: (_RANK[_leaf(f)], f.count("."), f),
    )
    chosen: list[str] = []
    for field in base:
        for name in (field, f"{field}.keyword"):
            if name in available_fields and len(chosen) < MAX_BARE_FIELDS:
                chosen.append(name)
    return chosen or list(DEFAULT_BARE_FIELDS)


def query_string_clause(query: str, available_fields: set[str] | None = None) -> dict:
    """The query_string clause for `query`: bare terms bounded to the index's text fields."""
    clause: dict = {"query": query}
    if has_bare_terms(query):
        clause["fields"] = bare_term_fields(available_fields)
        clause["lenient"] = True  # a numeric or date field in the list never fails the search
    return {"query_string": clause}
