"""Truncation must be visible in the trace, and ES|QL must never string-truncate.

Two confirmed defects:
  1. _extract_result_summary saw only the {response, metadata} envelope's absent inner
     fields and logged a bare "ok" for a truncated response — the trace lied.
  2. limit_response_size had structure-preserving branches for `hits` and `events` but
     an ES|QL result is columns/results, so it fell through to hard string truncation —
     JSON cut mid-array, unparseable.
"""

import json

from src.logging_config import _extract_result_summary
from src.utils.response_handler import limit_response_size


def test_trace_surfaces_truncation_not_ok():
    wrapped = {
        "response": {"hits_count": 300, "results": [[1]]},
        "metadata": {"truncated": True, "original_size_bytes": 500000, "size_bytes": 30000},
    }
    summary = _extract_result_summary(wrapped)
    assert "TRUNCATED" in summary, summary
    assert summary != "ok"
    assert "hits=300" in summary  # inner payload still summarized


def test_trace_unwraps_non_truncated_envelope():
    wrapped = {"response": {"total_hits": 5, "events": [1, 2]}, "metadata": {"truncated": False}}
    summary = _extract_result_summary(wrapped)
    assert "hits=5" in summary and "events=2" in summary
    assert "TRUNCATED" not in summary


def test_trace_flags_hard_truncated_string():
    wrapped = {"response": '{"columns": [ ... cut', "metadata": {"truncated": True}}
    assert "truncated-string" in _extract_result_summary(wrapped)


def test_lean_esql_sample_results_trimmed_not_string():
    # Lean ES|QL echoes every ECS field (mostly null) per row -> huge -> string truncation.
    # Drop nulls + trim rows, keeping a parseable dict.
    result = {
        "hits_count": 500,
        "summary": {"top_process.name": ["powershell.exe (5)"]},
        "sample_results": [
            {
                "process.name": "powershell.exe",
                "cmd": "x" * 80,
                "a": None,
                "b": None,
                **{f"n{j}": None for j in range(200)},
            }
            for _ in range(500)
        ],
    }
    out = limit_response_size(result, max_chars=32000)
    resp = out["response"]
    assert isinstance(resp, dict), "lean result must stay a parseable dict, not a truncated string"
    assert 0 < len(resp["sample_results"]) < 500
    assert all(v is not None for row in resp["sample_results"] for v in row.values()), "null fields dropped"
    assert resp["hits_count"] == 500
    assert out["metadata"]["truncated"] is True
    json.loads(json.dumps(resp, default=str))


def test_esql_result_trimmed_structurally_not_string():
    # A big ES|QL tabular result must stay a parseable dict with fewer rows.
    result = {
        "hits_count": 5000,
        "columns": [{"name": f"c{i}", "type": "keyword"} for i in range(5)],
        "results": [[f"row{r}-val{c}" * 20 for c in range(5)] for r in range(5000)],
    }
    out = limit_response_size(result, max_chars=32000)
    resp = out["response"]
    assert isinstance(resp, dict), "ES|QL result must not be hard string-truncated"
    assert "columns" in resp and len(resp["columns"]) == 5, "columns/schema preserved"
    assert out["metadata"]["truncated"] is True
    assert out["metadata"]["rows_returned"] < 5000
    assert out["metadata"]["total_rows"] == 5000
    # and it round-trips as JSON (the whole point)
    json.loads(json.dumps(resp, default=str))
