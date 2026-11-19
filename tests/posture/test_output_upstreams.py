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
