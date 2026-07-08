"""Velociraptor artifact `parameters` sanitizer must accept real-world globs.

Regression (Defect 1, live-reproduced 2026-07-07): `_sanitize_parameters`
split on commas quote-blind and demanded the caller hand-write the VQL literal
form ``key='value'``. Three failures fell out:

  * bare ``key=value``                    -> rejected outright
  * ``Glob='/tmp/{a,b,c}'`` (quoted glob) -> comma inside quotes shredded it
  * ``Glob=/tmp/{a,b,c}``  (bare glob)    -> comma inside braces shredded it

so a multi-path FileFinder glob (a core DFIR pattern) was impossible, and an
analyst burned five calls rediscovering the incantation.

The sanitizer now: accepts bare OR single-quoted values; does not split commas
that sit inside single quotes or ``{}`` brace-expansion; escapes each value for
VQL (Go-style ``\\`` and ``\'`` — verified honored by the live VQL engine) and
rebuilds a canonical ``k='v'`` string itself. Values may contain commas, braces,
backslashes and spaces; embedded quotes are neutralised, never injected.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.velociraptor_client import (  # noqa: E402
    _sanitize_parameters,
    _split_params,
    _vql_escape,
)


def _vql_unescape(v: str) -> str:
    """Reverse _vql_escape, mimicking the VQL engine's read of the literal."""
    out, i = [], 0
    while i < len(v):
        if v[i] == "\\" and i + 1 < len(v):
            out.append(v[i + 1])
            i += 2
        else:
            out.append(v[i])
            i += 1
    return "".join(out)


# --- accepted forms -------------------------------------------------------


def test_bare_key_value_is_quoted():
    assert _sanitize_parameters("ProcessRegex=.") == "ProcessRegex='.'"


def test_already_quoted_value_is_canonicalised():
    assert _sanitize_parameters("ProcessRegex='.'") == "ProcessRegex='.'"


def test_quoted_brace_glob_keeps_internal_commas():
    out = _sanitize_parameters("SearchFilesGlob='/tmp/{.cache.bin,.sysinfo.cache,.gdm}'")
    assert out == "SearchFilesGlob='/tmp/{.cache.bin,.sysinfo.cache,.gdm}'"


def test_bare_brace_glob_keeps_internal_commas():
    # No quotes at all — commas are protected by the {} brace depth.
    out = _sanitize_parameters("SearchFilesGlob=/tmp/{.cache.bin,.sysinfo.cache,.gdm}")
    assert out == "SearchFilesGlob='/tmp/{.cache.bin,.sysinfo.cache,.gdm}'"


def test_windows_path_backslashes_escaped():
    out = _sanitize_parameters(r"SearchFilesGlob=C:\Users\*")
    # backslashes doubled so VQL reads the literal path back
    assert out == r"SearchFilesGlob='C:\\Users\\*'"
    # round-trip through the VQL reader yields the original path
    inner = out[len("SearchFilesGlob='") : -1]
    assert _vql_unescape(inner) == r"C:\Users\*"


def test_multiple_pairs_mixed_quoting():
    out = _sanitize_parameters("IPRegex=.,PortRegex='^443$'")
    assert out == "IPRegex='.',PortRegex='^443$'"


def test_empty_and_whitespace_return_empty():
    assert _sanitize_parameters("") == ""
    assert _sanitize_parameters("   ") == ""


# --- injection safety -----------------------------------------------------


def test_injection_payload_is_neutralised():
    # Attempt to break out of dict() and start a second collect_client.
    payload = "SearchFilesGlob=x') OR collect_client(client_id='C.evil"
    out = _sanitize_parameters(payload)
    # exactly one key='...' pair survives (payload cannot open a second)
    pairs = _split_params(out)
    assert len(pairs) == 1
    # the value round-trips to the literal attacker text — inert inside a string
    key, _, val = pairs[0].partition("=")
    assert key == "SearchFilesGlob"
    assert _vql_unescape(val[1:-1]) == "x') OR collect_client(client_id='C.evil"
    # no bare (unescaped) single quote can terminate the literal early
    assert _vql_escape("x') OR collect_client(client_id='C.evil") == ("x\\') OR collect_client(client_id=\\'C.evil")


def test_comma_outside_quotes_in_payload_makes_extra_key_not_injection():
    # A top-level comma just yields another key='...' — unknown env vars are
    # inert to the artifact; there is still no way to inject VQL.
    out = _sanitize_parameters("A=1,B=2")
    assert out == "A='1',B='2'"


# --- rejected forms -------------------------------------------------------


def test_pair_without_equals_is_rejected():
    with pytest.raises(ValueError):
        _sanitize_parameters("justsometext")


def test_non_identifier_key_is_rejected():
    with pytest.raises(ValueError):
        _sanitize_parameters("1bad=value")


# --- splitter unit --------------------------------------------------------


def test_split_params_respects_quotes_and_braces():
    assert _split_params("a=1,b=2") == ["a=1", "b=2"]
    assert _split_params("g='/x/{a,b}'") == ["g='/x/{a,b}'"]
    assert _split_params("g=/x/{a,b,c}") == ["g=/x/{a,b,c}"]
    assert _split_params("g=/x/{a,b},h=2") == ["g=/x/{a,b}", "h=2"]


# --- apostrophe / punctuation in values (Codex PR #18 P2) ------------------


def test_apostrophe_in_value_does_not_swallow_following_param():
    # A literal apostrophe in a Windows path used to flip quote-tracking so the
    # trailing parameter was absorbed into the glob value and the collection ran
    # with the wrong env — silently. The value must round-trip and Recursive=Y
    # must survive as its own parameter.
    out = _sanitize_parameters(r"SearchFilesGlob=C:\Users\O'Brien\*,Recursive=Y")
    pairs = _split_params(out)
    assert [p.partition("=")[0] for p in pairs] == ["SearchFilesGlob", "Recursive"]
    assert _vql_unescape(pairs[0].partition("=")[2][1:-1]) == r"C:\Users\O'Brien\*"
    assert pairs[1] == "Recursive='Y'"


def test_split_params_splits_only_before_a_key():
    # apostrophe mid-value no longer merges the following key=value
    assert _split_params(r"g=C:\Users\O'Brien\*,h=2") == [r"g=C:\Users\O'Brien\*", "h=2"]
    # a comma NOT followed by key= stays inside the value (bare CSV-ish value)
    assert _split_params("g=a,b,c") == ["g=a,b,c"]
    # '=' inside a brace glob is preserved; the top-level comma still splits
    assert _split_params("g=/x/{a=1,b=2},h=3") == ["g=/x/{a=1,b=2}", "h=3"]
