"""Rendering of upstream replies: upstream data, so control characters never reach the terminal."""

from __future__ import annotations

import json

from src.posture.output import render

FINDINGS = [
    {"c": 0, "s": 2, "id": "CVE-2026-0001", "an": "django", "av": "3.2.0", "fv": "3.2.5", "ap": "requirements.txt"},
    {"c": 3, "s": 4, "id": "github-pat", "an": "github-pat", "ap": "deploy.env", "f": "deploy.env", "ln": 1},
    {"c": 1, "s": 3, "id": "DS-0002\x1b[31m", "an": "root user\x07", "ap": "Dockerfile"},
]


def _call(text: str, truncated: bool = False) -> dict:
    return {"upstream": "trivy", "tool": "scan_filesystem", "untrusted": text, "truncated": truncated}


def test_trivy_findings_as_a_table_most_severe_first_and_cleaned():
    reply = json.dumps({"batch_id": "b", "counts": {}, "findings": FINDINGS, "complete": True})
    out = render("upstream_call", _call(reply), "table")
    lines = out.splitlines()
    assert "3 findings" in lines[0] and lines[3].startswith("CRITICAL  secret")
    assert "deploy.env:1" in out and "\x1b" not in out and "\x07" not in out
    assert "django 3.2.0" in out and "3.2.5" in out


def test_trivy_summary_counts_and_an_incomplete_reply_says_so():
    reply = json.dumps({"findings": FINDINGS, "complete": False})
    out = render("upstream_call", _call(reply), "summary")
    assert "more findings than one reply holds" in out and "  CRITICAL secret: 1" in out


def test_a_reply_posture_cannot_read_is_printed_cleaned():
    for text, truncated in (("not json\x1b]0;title\x07", False), ('{"findings": [', True)):
        out = render("upstream_call", _call(text, truncated), "table")
        assert "upstream data (untrusted)" in out and "\x1b" not in out and "\x07" not in out
    osv = {"upstream": "osv", "tool": "get_vulnerability_details", "untrusted": '{"id": "CVE-1"}', "truncated": False}
    assert '{"id": "CVE-1"}' in render("upstream_call", osv, "summary")


def test_odd_values_from_the_upstream_never_crash_the_rendering():
    odd = [{"c": [1], "s": {"x": 1}, "id": None}, {"c": True, "s": "HIGH"}, "not a dict"]
    reply = json.dumps({"findings": odd, "complete": True})
    for fmt in ("table", "summary"):
        assert "2 findings" in render("upstream_call", _call(reply), fmt)


# ── direct tests (CI policy: every public function named by a test) ──

HEAD = "trivy.scan_filesystem, upstream data (untrusted)"


def _table(headers, rows) -> str:
    """A stand-in for the CLI's table: shows exactly the headers and rows render_call hands it."""
    return "\n".join(" | ".join(row) for row in (headers, *rows))


def test_render_call_tabulates_trivy_findings_most_severe_first():
    from src.posture.output_upstreams import render_call

    out = render_call(_call(json.dumps({"findings": FINDINGS, "complete": True})), "table", _table)
    head, headers, *rows = out.splitlines()
    assert head == f"{HEAD}: 3 findings"
    assert headers == "SEVERITY | CATEGORY | ID | PACKAGE / RULE | FIXED IN | WHERE"
    assert [row.split(" | ")[:2] for row in rows] == [["CRITICAL", "secret"], ["HIGH", "misconfiguration"],
                                                      ["MEDIUM", "vulnerability"]]  # fmt: skip
    assert rows[0] == "CRITICAL | secret | github-pat | github-pat |  | deploy.env:1"
    assert rows[2] == "MEDIUM | vulnerability | CVE-2026-0001 | django 3.2.0 | 3.2.5 | requirements.txt"


def test_render_call_caps_the_table_and_says_how_many_more_or_that_there_are_none():
    from src.posture.output_upstreams import MAX_ROWS, render_call

    many = [{"c": 0, "s": 1, "id": f"CVE-2026-{i:05d}"} for i in range(MAX_ROWS + 5)]
    out = render_call(_call(json.dumps({"findings": many, "complete": True})), "table", _table)
    assert out.count("CVE-2026-") == MAX_ROWS and out.endswith("\n... 5 more (-o json)")
    empty = render_call(_call(json.dumps({"findings": [], "complete": True})), "table", _table)
    assert empty == f"{HEAD}: 0 findings\nNo findings."


def test_render_call_summary_counts_by_severity_and_category():
    from src.posture.output_upstreams import render_call

    reply = json.dumps({"findings": [*FINDINGS, FINDINGS[0]], "complete": True})
    assert render_call(_call(reply), "summary", _table).splitlines() == [
        f"{HEAD}: 4 findings",
        "  CRITICAL secret: 1",
        "  HIGH misconfiguration: 1",
        "  MEDIUM vulnerability: 2",
    ]


def test_render_call_prints_a_truncated_or_other_reply_as_cleaned_lines_never_as_a_table():
    from src.posture.output_upstreams import render_call

    def no_table(headers, rows):
        raise AssertionError("a reply posture does not parse is never tabulated")

    truncated = render_call(_call('{"findings": []}', truncated=True), "table", no_table)
    assert truncated == 'trivy.scan_filesystem (truncated), upstream data (untrusted):\n{"findings": []}'
    other = {"upstream": "osv", "tool": "query", "untrusted": "a\x1bb\nc", "truncated": False}
    assert render_call(other, "table", no_table) == "osv.query, upstream data (untrusted):\na b\nc"
