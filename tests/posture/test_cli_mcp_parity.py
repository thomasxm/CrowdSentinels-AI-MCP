"""CLI and MCP offer the same posture features (owner, 2026-11-15: the AI drives everything over
MCP; "Cli tool is important too, features should be able to use with cli"). A new MCP tool or CLI
command fails this test until the other side has it, or the exception below says why not."""

from __future__ import annotations

import argparse
import asyncio

import yaml

# MCP tool -> the CLI command that does the same
PARITY = {
    "posture_doctor": "doctor",
    "posture_scope_summary": "scope show",
    "posture_inventory_resolve": "inventory resolve",
    "posture_check_access": "check-access",
    "posture_scan_prepare": "scan",  # the CLI scans at once; MCP prepares (host list, token), then starts
    "posture_scan_start": "scan",
    "posture_runs": "jobs list",
    "posture_run_status": "jobs show",
    "posture_run_cancel": "jobs cancel",
    "posture_leads_export": "leads export",
    "posture_holds_list": "holds list",
    "posture_findings_query": "findings list",
    "posture_finding_show": "findings show",
    "posture_findings_import": "findings import",
    "posture_bloodhound_check": "bloodhound check",
    "posture_bloodhound_assess": "bloodhound assess",
    "posture_bloodhound_query": "bloodhound query",
    "posture_bloodhound_lookup": "bloodhound lookup",
    "posture_bundle_build": "bundle build",
    "posture_bundle_verify": "bundle verify",
    "posture_executor_sync": "executor sync",
    "posture_executor_status": "executor status",
    "posture_segments_status": "segments status",
    "posture_export": "export",
    "posture_scanners": "scanners",
    "posture_host_summary": "host-summary",
    "posture_exposure": "exposure",
    "posture_vuln_lookup": "vuln",
    "posture_kibana_objects": "kibana-objects",
    "posture_handoff_import": "handoff import",
    "posture_handoffs": "handoff list",
    "posture_handoff_report": "handoff report",
    "posture_webhooks_status": "webhooks status",
    "posture_webhooks_deliver": "webhooks deliver",
    "posture_webhook_test": "webhooks test",
    "posture_findings_sync": "findings sync",
    "posture_tools_list": "tools list",
    "posture_tools_install": "tools install",
    "posture_data_status": "data status",
    "posture_data_refresh": "data refresh",
    "posture_sbom_list": "sbom list",
    "posture_sbom_rematch": "sbom rematch",
    "posture_network_discover": "network discover",
    "posture_setup_check": "setup",  # --check
    "posture_token_revoke": "token revoke",
    "posture_approval_requests": "approvals list",
    "posture_approval_cancel": "approvals cancel",
    "posture_scope_import_request": "approvals request scope-import",
    "posture_hold_ack_request": "approvals request hold-ack",
    "posture_token_create_request": "approvals request token",
    "posture_setup_apply_request": "approvals request setup",
    "remediate_approval_request": "approvals request remediate",
    "posture_scope_import": "approvals confirm",
    "posture_hold_ack": "approvals confirm",
    "posture_token_create": "approvals confirm",
    "posture_exception_approve_request": "approvals request exception",
    "posture_exception_approve": "approvals confirm",
    "posture_exception_request": "exception request",
    "posture_exceptions": "exception list",
    "posture_exception_show": "exception show",
    "posture_exception_revoke": "exception revoke",
    "posture_vex_import": "vex import",
    "posture_setup_apply": "approvals confirm",
    "remediate_approve": "approvals confirm",
    "remediate_plan": "remediate plan",
    "remediate_list": "remediate list",
    "remediate_plan_show": "remediate show",
    "remediate_status": "remediate status",
    "posture_ad_guidance": "remediate guidance",  # Active Directory only: `remediate guidance --layer active_directory`
    "posture_fix_guidance": "remediate guidance",
    "remediate_reject": "remediate reject",
    "remediate_ticket": "remediate ticket",
    "remediate_ticket_sync": "remediate ticket-sync",
    "remediate_apply": "remediate apply",
    "remediate_verify": "remediate verify",
    "remediate_rollback": "remediate rollback",
    "osv_get_vulnerability_details": "upstream vuln",
    "osv_scan_vulnerable_dependencies": "upstream scan",
    "trivy_scan_filesystem": "upstream scan-fs",
    "fleet_get_total_system_count": "upstream fleet",
    "fleet_get_aggregate_platforms": "upstream fleet",
    "fleet_get_fleets": "upstream fleet",
    "fleet_get_labels": "upstream fleet",
    "fleet_get_policies": "upstream fleet",
    "fleet_get_endpoints": "upstream fleet",
    "fleet_get_host": "upstream fleet",
    "fleet_get_host_policies": "upstream fleet",
    "fleet_get_software": "upstream fleet",
    "fleet_get_policy_compliance": "upstream fleet",
    "fleet_get_policy_hosts": "upstream fleet",
    "fleet_get_vulnerability_impact": "upstream fleet",
    "fleet_get_vulnerability_hosts": "upstream fleet",
    "cac_list_products": "upstream content",
    "cac_list_profiles": "upstream content",
    "cac_get_profile_details": "upstream content",
    "cac_search_rules": "upstream content",
    "cac_get_rule_details": "upstream content",
    "cac_get_rule_product_availability": "upstream content",
    "cac_list_controls": "upstream content",
    "cac_get_control_details": "upstream content",
    "cac_search_control_requirements": "upstream content",
}
# CLI commands with no MCP tool of their own, and why
CLI_ONLY = {
    "jobs run-queue": "the job runner itself (the worker unit runs it)",
    "jobs run-one": "the job runner itself",
    "tools verify": "posture_tools_list reports the same states",
    "upstream list": "posture_doctor's `upstreams` check reports the same status",
    "approvals sign": "the approver's own key signs: the person's step",
    "bundle sign": "the organisation's key signs a bundle: the person's step, as approving is",
    "remediate approve": "a person at this terminal; MCP and scripts: approvals request remediate + confirm",
    "exception approve": "a person at this terminal; MCP and scripts: approvals request exception + confirm",
    "scope import": "a person at this terminal; MCP and scripts: approvals request scope-import + confirm",
    "token create": "an administrator at this terminal; MCP and scripts: approvals request token + confirm",
    "webhooks reset": "skipping undelivered events is the operator's decision, at this terminal",
    "webhooks skip": "skipping an undelivered event is the operator's decision, at this terminal",
    "tenants list": "an MCP server serves one team and never sees the others (the controller's administrator)",
    "quickstart": "first-run interactive wizard: it asks a person at the terminal, so an MCP tool is not a fit",
    "watch": "follows the server's own log on the operator's terminal until Ctrl+C: not a tool call",
}


def _cli_commands() -> set[str]:
    from src.posture import cli

    parser = argparse.ArgumentParser()
    output = argparse.ArgumentParser(add_help=False)
    output.add_argument("-o", "--output", default="json")
    cli.register(parser.add_subparsers(), output)

    def leaves(node: argparse.ArgumentParser, prefix: str) -> list[str]:
        found: list[str] = []
        for action in node._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, child in action.choices.items():
                    found += leaves(child, f"{prefix} {name}".strip())
        return found or [prefix]

    return {leaf.removeprefix("posture ") for leaf in leaves(parser, "")}


def _mcp_tools() -> set[str]:
    from fastmcp import Client

    from src.posture.server import build_server

    async def names() -> set[str]:
        async with Client(build_server()) as client:
            return {tool.name for tool in await client.list_tools()}

    return asyncio.run(names())


def test_every_mcp_tool_has_its_cli_command_and_every_cli_command_its_tool(configured_home):
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}  # every optional tool group on
    document["upstreams"] = [{"name": "osv", "preset": "osv",
                              "allow": ["get_vulnerability_details", "scan_vulnerable_dependencies"]},
                             {"name": "trivy", "preset": "trivy", "allow": ["scan_filesystem"]},
                             {"name": "cac", "preset": "cac", "allow": list(upstreams_cac_lookups())},
                             {"name": "fleet", "preset": "fleet", "allow": list(upstreams_fleet_tools()),
                              "fleet_url": "https://fleet.example.com", "fleet_api_key_file": "/nonexistent/token",
                              "binary_sha256": "0" * 64}]  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    tools, commands = _mcp_tools(), _cli_commands()
    assert sorted(tools - set(PARITY)) == [], "MCP tools without a CLI command"
    assert sorted(set(PARITY) - tools) == [], "PARITY names tools the server does not have"
    assert sorted(set(PARITY.values()) - commands) == [], "PARITY names CLI commands that do not exist"
    assert sorted(commands - set(PARITY.values()) - set(CLI_ONLY)) == [], "CLI commands without an MCP tool"
    assert sorted(set(CLI_ONLY) - commands) == [], "CLI_ONLY names commands that do not exist"


# ── the CLI's side of the signed gate, run as the real CLI ───────────────────────────────────────
def _keypair(folder, name):
    import subprocess

    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key, (folder / f"{name}.pub").read_text().strip()


def test_the_cli_requests_signs_and_confirms_like_mcp(configured_home, tmp_path, make_scope):
    import json
    from datetime import datetime, timezone

    from tests.posture.test_cli import run_cli

    alice, alice_pub = _keypair(tmp_path, "alice")
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0,
                               "approver_keys": [{"identity": "alice@corp", "key": alice_pub}]}  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    scope = tmp_path / "new-scope.yaml"
    scope.write_text(yaml.safe_dump(make_scope(datetime.now(timezone.utc), authorised_by="CISO (CLI)")))

    asked = run_cli(configured_home, "posture", "approvals", "request", "scope-import", str(scope), "-o", "json")
    assert asked.returncode == 0, asked.stderr
    request_id = json.loads(asked.stdout)["request_id"]
    table = run_cli(configured_home, "posture", "approvals", "list", "-o", "table")
    assert request_id in table.stdout and "scope_import" in table.stdout
    early = run_cli(configured_home, "posture", "approvals", "confirm", request_id, "-o", "summary")
    assert early.returncode == 2 and "not signed yet" in early.stderr
    unasked = run_cli(configured_home, "posture", "approvals", "sign", request_id, "--key", str(alice))
    assert unasked.returncode == 2 and "typed confirmation" in unasked.stderr, "no terminal, no --yes: nothing signed"
    signed = run_cli(configured_home, "posture", "approvals", "sign", request_id, "--key", str(alice), "--yes",
                     "-o", "summary")  # fmt: skip
    assert signed.returncode == 0 and "as alice@corp" in signed.stdout
    assert "CISO (CLI)" in signed.stderr, "the signer is shown exactly what they sign"
    assert "the scope, as it will be installed:" in signed.stderr and f'"request_id": "{request_id}"' in signed.stderr
    assert "signs without a touch" in signed.stderr, "an ed25519 file key is no FIDO key: the signer is told"
    done = run_cli(configured_home, "posture", "approvals", "confirm", request_id, "-o", "json")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["approved_by"] == "alice@corp"
    assert (configured_home / "config" / "scope.yaml").read_bytes() == scope.read_bytes()
    again = run_cli(configured_home, "posture", "approvals", "confirm", request_id, "-o", "summary")
    assert again.returncode == 2 and "used, or never made" in again.stderr


def test_the_cli_hold_grant_and_upstream_argument_policy(configured_home):
    from tests.posture.test_cli import run_cli

    unknown = run_cli(configured_home, "posture", "check-access", "group:linux", "--hold-grant", "apr-0000000000000000")
    assert unknown.returncode == 2 and "no hold grant" in unknown.stderr
    malformed = run_cli(configured_home, "posture", "scan", "group:linux", "--hold-grant", "../x", "--layer", "config")
    assert malformed.returncode == 2 and "hold_grant" in malformed.stderr
    vuln = run_cli(configured_home, "posture", "upstream", "vuln", "../etc", "-o", "summary")
    assert vuln.returncode == 2 and "CVE, GHSA or OSV" in vuln.stderr
    none = run_cli(configured_home, "posture", "upstream", "list", "-o", "table")
    assert none.returncode == 0 and "No upstreams configured." in none.stdout


def upstreams_cac_lookups():
    from src.posture.upstreams import CAC_TOOLS

    return CAC_TOOLS


def upstreams_fleet_tools():
    from src.posture.upstreams import FLEET_TOOLS

    return FLEET_TOOLS
