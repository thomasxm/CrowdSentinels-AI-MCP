"""Posture MCP server over a real MCP session (FastMCP in-memory transport)."""

from __future__ import annotations

import json
import sys

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from src.posture.server import SERVER_NAME, build_server
from src.version import __version__

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)

READ_ONLY_TOOLS = {
    "posture_doctor",
    "posture_scope_summary",
    "posture_inventory_resolve",
    "posture_findings_query",
    "posture_run_status",
    "posture_runs",
    "posture_holds_list",
    "posture_tools_list",
    "posture_data_status",
    "posture_sbom_list",
    "posture_setup_check",
    "posture_approval_requests",
    "posture_finding_show",
    "posture_ad_guidance",  # AD fixes to review: guidance only, never a change
    "posture_fix_guidance",  # every finding's fix (commands, the plan that makes it): read-only
    "posture_bloodhound_check",  # the organisation's BloodHound: its version and the tokens' roles
    "posture_bloodhound_query",  # read-only Cypher through posture's policy (Read-Only token)
    "posture_bloodhound_lookup",
    "posture_bundle_verify",  # checks a bundle under <home>/bundles against the approver keys
    "posture_executor_status",  # reads the Semaphore project, changes nothing
    "posture_segments_status",  # reads posture.yaml and posture's known_hosts, connects nowhere
    "posture_webhooks_status",  # reads posture.yaml, the ledger and the cursors, connects nowhere
    "posture_handoffs",  # lists the imported handoffs
    "posture_scanners",
    "posture_host_summary",
    "posture_exposure",
    "posture_vuln_lookup",
    "posture_exceptions",  # reads the exception records and the store
    "posture_exception_show",
}
# posture-local state only (a token, a queued job, the ledger); the scans they start read hosts
SCAN_TOOLS = {
    "posture_scan_prepare",
    "posture_scan_start",
    "posture_run_cancel",
    "posture_leads_export",
    "posture_export",
    "posture_handoff_import",
    "posture_handoff_report",
    "posture_kibana_objects",
    "posture_exception_request",  # a request changes nothing until a person approves it
    "posture_exception_revoke",  # reopens findings: hides nothing
    "posture_vex_import",  # a not_affected request, approved like any other
}  # write under the posture home
# operations the CLI has, queued as jobs (src/posture/operations.py); none changes a host
OPERATION_TOOLS = {"posture_check_access", "posture_tools_install", "posture_data_refresh", "posture_sbom_rematch",
                   "posture_network_discover", "posture_findings_sync", "posture_findings_import",
                   "posture_bundle_build", "posture_executor_sync", "posture_webhooks_deliver",
                   "posture_webhook_test"}  # fmt: skip
# what changes what the AI may do: each needs a person's signature (request, then confirm), but revoke
# and cancel (which withdraws the caller's own request)
GATED_TOOLS = {"posture_scope_import_request", "posture_scope_import", "posture_hold_ack_request", "posture_hold_ack",
               "posture_token_create_request", "posture_token_create", "posture_token_revoke",
               "posture_setup_apply_request", "posture_setup_apply", "posture_approval_cancel",
               "posture_exception_approve_request", "posture_exception_approve"}  # fmt: skip
# reads the organisation's BloodHound (Read-Only token) and files findings in posture's store; no host
BLOODHOUND_TOOLS = {"posture_bloodhound_assess"}
EXPECTED_TOOLS = READ_ONLY_TOOLS | SCAN_TOOLS | OPERATION_TOOLS | GATED_TOOLS | BLOODHOUND_TOOLS


def _payload(content) -> dict:
    return json.loads(content[0].text)


@pytest.mark.asyncio
async def test_tool_surface_reads_or_queues_scans_and_never_changes_hosts(configured_home):
    async with Client(build_server()) as client:
        tools = await client.list_tools()
    assert {tool.name for tool in tools} == EXPECTED_TOOLS
    assert all(tool.annotations is not None and not tool.annotations.destructiveHint for tool in tools)
    assert {tool.name for tool in tools if tool.annotations.readOnlyHint} == READ_ONLY_TOOLS
    assert not any(tool.name.startswith("remediate_") for tool in tools)


@pytest.mark.asyncio
async def test_inventory_resolve_refuses_out_of_scope_hosts(configured_home):
    async with Client(build_server()) as client:
        content = await client.call_tool("posture_inventory_resolve", {"selector": "group:linux"})
    data = _payload(content)
    assert [h["name"] for h in data["in_scope"]] == ["web01.corp.example"]
    refused = {r["name"]: r["reasons"] for r in data["refused"]}
    assert refused["db01.corp.example"] == ["excluded_cidr:192.0.2.128/25:192.0.2.200"]
    assert "never-exposed-fixture-value" not in content[0].text


@pytest.mark.asyncio
async def test_invalid_selector_is_a_tool_error(configured_home):
    async with Client(build_server()) as client:
        with pytest.raises(ToolError, match="selector"):
            await client.call_tool("posture_inventory_resolve", {"selector": "group:../../etc"})


@pytest.mark.asyncio
async def test_doctor_and_scope_summary(configured_home):
    async with Client(build_server()) as client:
        doctor = _payload(await client.call_tool("posture_doctor", {}))
        scope = _payload(await client.call_tool("posture_scope_summary", {}))
    assert doctor["ready"] is True
    assert scope["status"] == "active"
    assert scope["include"]["cidrs"] == ["192.0.2.0/24"]
    assert scope["network_scanning_allowed"] is False


@pytest.mark.asyncio
async def test_missing_scope_is_reported_not_hidden(posture_home):
    async with Client(build_server()) as client:
        scope = _payload(await client.call_tool("posture_scope_summary", {}))
    assert scope["status"] == "missing"


def test_server_identity():
    server = build_server()
    assert server.name == SERVER_NAME == "crowdsentinel-posture-mcp-server"
    assert server._mcp_server.version == __version__


@pytest.mark.asyncio
async def test_scan_tools_prepare_list_and_refuse_bad_ids(configured_home):
    from fastmcp.exceptions import ToolError

    async with Client(build_server()) as client:
        prepared = _payload(await client.call_tool("posture_scan_prepare", {"selector": "group:linux"}))
        runs = _payload(await client.call_tool("posture_runs", {}))
        with pytest.raises(ToolError, match="not a job id"):
            await client.call_tool("posture_run_status", {"job_id": "../etc"})
        with pytest.raises(ToolError, match="confirm_all"):
            await client.call_tool("posture_scan_prepare", {"selector": "all"})
        with pytest.raises(ToolError, match="not a prepare token"):
            await client.call_tool("posture_scan_start", {"prepare_token": "x"})
        with pytest.raises(ToolError, match="not a job id"):
            await client.call_tool("posture_run_cancel", {"job_id": "nope"})
    assert prepared["selector"] == "group:linux" and "will_scan" in prepared and "not_run" in prepared
    assert prepared["note"].startswith("Read-only") and runs == {"jobs": []}
