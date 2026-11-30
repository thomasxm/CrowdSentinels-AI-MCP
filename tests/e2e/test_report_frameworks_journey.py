"""E2E: an analyst's hunt ends in a report whose Pyramid of Pain and Diamond Model come from the
evidence the hunt found, over a real MCP client, a real server subprocess and real Elasticsearch.

The seeded scenario (tests/suite/seed.py): 3 failed logons from ATTACKER_IP against VICTIM_HOST,
an encoded PowerShell script block and a whoami process. A live range hunt wrote these sections
by hand before generate_investigation_report built them (PR #66).
"""

import json

import pytest
from fastmcp import Client
from tests.suite.seed import ATTACKER_IP, VICTIM_HOST


def _payload(result) -> dict:
    blocks = result if isinstance(result, list) else (getattr(result, "content", None) or [])
    for block in blocks:
        text = getattr(block, "text", None)
        if text:
            return json.loads(text)
    raise AssertionError(f"no JSON payload in {str(result)[:200]}")


@pytest.mark.asyncio
async def test_the_report_frameworks_reflect_what_the_hunt_found(mcp_server_proc, seeded_index):
    async with Client(mcp_server_proc.url) as client:
        # -- the server told the analyst's AI what a complete investigation needs ---------
        instructions = " ".join((client.initialize_result.instructions or "").split())
        assert "must include the ATT&CK mapping, the Pyramid of Pain ranking, the Diamond Model" in instructions

        # -- hunt the seeded attack, analyse the real hits, report ------------------------
        hits = _payload(await client.call_tool(
            "search_documents", {"index": seeded_index, "body": {"query": {"match_all": {}}, "size": 20}}
        ))  # fmt: skip
        analysis = _payload(await client.call_tool(
            "analyze_search_results", {"search_results": hits, "context": "seeded brute force and execution"}
        ))  # fmt: skip
        report = _payload(await client.call_tool(
            "generate_investigation_report",
            {"analysis_results": [analysis], "investigation_context": "seeded brute force and execution"},
        ))  # fmt: skip

    # -- the Pyramid ranks what the hunt found, behaviours first -----------------------------
    pyramid = report["pyramid_of_pain"]
    assert analysis["summary"]["total_events"] == 5, analysis["summary"]  # the analyser saw the seeded events
    assert pyramid["ranking"], f"empty pyramid: {pyramid}"
    found_techniques = {t["technique_id"] for t in report["all_techniques"]}
    # the seed planted a brute force (4625 x3), encoded PowerShell (4104) and whoami (4688)
    assert {"T1110", "T1059.001", "T1033"} <= found_techniques, found_techniques
    top = pyramid["ranking"][0]
    assert top["name"] == "TTPs" and top["count"] == len(found_techniques), (top, found_techniques)
    assert all(example.split()[0] in found_techniques for example in top["examples"]), top

    # -- the Diamond names the seeded attacker and the seeded host ----------------------------
    diamond = report["diamond_model"]
    assert ATTACKER_IP in json.dumps(diamond["infrastructure"]), diamond["infrastructure"]
    # 203.0.113.0/24 is a documentation range: real data never routes it, so it is non-public
    assert ATTACKER_IP in diamond["infrastructure"]["non_public"]["values"]
    assert VICTIM_HOST in diamond["target"]["hosts"]["values"], diamond["target"]
    assert diamond["adversary"].startswith("Not attributed")
    assert "target" not in diamond["gaps"] and "infrastructure" not in diamond["gaps"]


@pytest.mark.asyncio
async def test_an_eql_hunt_is_analysed_not_reported_clean(mcp_server_proc, seeded_index):
    """eql_search tells the AI to run analyze_search_results next; its {"events": [...]} answer
    used to be read as zero events, so every EQL hunt was reported 'No suspicious activity'."""
    async with Client(mcp_server_proc.url) as client:
        eql = _payload(await client.call_tool("eql_search", {"index": seeded_index, "query": "any where true"}))
        analysis = _payload(await client.call_tool(
            "analyze_search_results", {"search_results": eql, "context": "seeded EQL hunt"}
        ))  # fmt: skip

    assert analysis["summary"]["total_events"] == 5, analysis["summary"]
    assert analysis["severity_assessment"] not in ("low", "unknown"), analysis["severity_assessment"]
    found = {t["technique_id"] for t in analysis["mitre_attack_techniques"]}
    assert {"T1110", "T1059.001", "T1033"} <= found, found
