"""Velociraptor field lists: real artifact columns are selectable, the query stays injection-safe.

A live hunt asked velociraptor_autoruns for the artifact's own columns ("Entry Location",
"SHA-1") and the tool refused them. They are now backtick-quoted in the VQL column list.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from src.clients.velociraptor_client import _sanitize_fields

REPO = pathlib.Path(__file__).resolve().parents[1]


def test_real_autoruns_columns_are_quoted_not_refused():
    asked = "Time,Entry Location,Entry,Enabled,Category,Image Path,Launch String,Signer,SHA-1"
    assert _sanitize_fields(asked) == (
        "Time,`Entry Location`,Entry,Enabled,Category,`Image Path`,`Launch String`,Signer,`SHA-1`"
    )


@pytest.mark.parametrize("plain", ["*", "Pid,Name,CommandLine", "OS.Hostname,Pid", "Fqdn"])
def test_plain_names_and_member_access_pass_as_they_are(plain):
    assert _sanitize_fields(plain) == plain


def test_spaces_around_commas_are_tidied():
    assert _sanitize_fields(" Pid , Name ") == "Pid,Name"


@pytest.mark.parametrize(
    "bad",
    ["Name`) FROM x --", "Name'", 'Name"', "a;b", "a,,b", ",", "Name)", "a/*b*/", "$x"],
)
def test_anything_that_could_change_the_query_is_refused(bad):
    with pytest.raises(ValueError, match="Invalid fields parameter"):
        _sanitize_fields(bad)


def _field_lists_in_the_tools() -> set[str]:
    """Every literal field list in the tools: parameter defaults AND values assigned in the body
    (the Linux netstat default is assigned, with ``AS`` aliases)."""
    found: set[str] = set()
    for name in ("velociraptor_tools.py", "cross_correlation.py"):
        tree = ast.parse((REPO / "src" / "tools" / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args.args[-len(node.args.defaults) :] if node.args.defaults else []
                pairs = list(zip(args, node.args.defaults)) + list(zip(node.args.kwonlyargs, node.args.kw_defaults))
                for arg, default in pairs:
                    if (
                        arg.arg.lower() == "fields"
                        and isinstance(default, ast.Constant)
                        and isinstance(default.value, str)
                    ):
                        found.add(default.value)
            elif (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                if any(isinstance(t, ast.Name) and t.id.lower() == "fields" for t in node.targets):
                    found.add(node.value.value)
    return found


def test_every_field_list_in_the_tools_is_unchanged():
    lists = _field_lists_in_the_tools()
    assert any(" AS " in f for f in lists), "the Linux netstat aliases must be among the scanned lists"
    assert {f: _sanitize_fields(f) for f in lists} == {f: f for f in lists}


def test_an_alias_is_kept_and_its_source_column_quoted_when_needed():
    assert _sanitize_fields("ProcInfo.Name AS Name,Pid as P") == "ProcInfo.Name AS Name,Pid AS P"
    assert _sanitize_fields("Entry Location AS Loc,SHA-1") == "`Entry Location` AS Loc,`SHA-1`"
