"""MCP tools for what changes what the AI may do (src/posture/gated.py): importing a scope,
acknowledging IR holds, creating access tokens, applying setup. Each is a `*_request` (validated,
returns a one-use request for a person to sign) and a confirmation that runs only with the
approver's signature (given here, or stored by `crowdsentinel posture approvals sign`). Revoking
a token narrows access and needs no signature.

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from typing import Any

from fastmcp import FastMCP

from src.posture import gated
from src.posture.service import ServiceContext
from src.posture.tools.readonly import _guarded
from src.posture.tools.scan import LOCAL_STATE, mcp_actor

TAGS = {"posture", "approval"}


def register_gated_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    @mcp.tool(name="posture_scope_import_request", annotations=LOCAL_STATE, tags=TAGS)
    def posture_scope_import_request(scope_yaml: str) -> dict[str, Any]:
        """Ask a person to approve a new scope (the rules of engagement: who authorised it, when it
        is valid, which networks and names are in and out, whether network scanning is allowed).
        `scope_yaml` is the scope file's content; it is validated now and nothing is installed.
        Returns a one-use `request_id` (valid 30 minutes) and the exact record: show it to the
        user, who signs it with their approver key (`sign_on_controller` or `sign_anywhere`); then
        call `posture_scope_import`. The other `*_request` tools work the same way."""
        return _guarded(lambda: gated.scope_import_request(ctx, scope_yaml, mcp_actor()))

    @mcp.tool(name="posture_scope_import", annotations=LOCAL_STATE, tags=TAGS)
    def posture_scope_import(request_id: str, signature: str | None = None) -> dict[str, Any]:
        """Install the scope an approval request names, once the approver's signature verifies."""
        return _guarded(lambda: gated.scope_import_confirm(ctx, request_id, signature, mcp_actor()))

    @mcp.tool(name="posture_hold_ack_request", annotations=LOCAL_STATE, tags=TAGS)
    def posture_hold_ack_request(selector: str, investigations: list[str]) -> dict[str, Any]:
        """Ask a person to let posture scan or check hosts incident response holds
        (`investigations`: ids from `posture_holds_list`) for exactly this `selector`."""
        return _guarded(lambda: gated.hold_ack_request(ctx, selector, investigations, mcp_actor()))

    @mcp.tool(name="posture_hold_ack", annotations=LOCAL_STATE, tags=TAGS)
    def posture_hold_ack(request_id: str, signature: str | None = None) -> dict[str, Any]:
        """Turn a signed hold acknowledgement into a grant (valid one hour, for its selector only):
        pass its `grant_id` as `hold_grant` to `posture_scan_prepare` or `posture_check_access`."""
        return _guarded(lambda: gated.hold_ack_confirm(ctx, request_id, signature, mcp_actor()))

    @mcp.tool(name="posture_token_create_request", annotations=LOCAL_STATE, tags=TAGS)
    def posture_token_create_request(subject: str, lifetime: str = "8h", scopes: list[str] | None = None) -> dict:
        """Ask a person to approve a bearer token for the HTTP transport (`subject`: who it is for;
        `lifetime` like 8h or 30m, at most service.auth.max_token_lifetime_hours (24 by default); `scopes`, default the configured required ones)."""
        return _guarded(lambda: gated.token_create_request(ctx, subject, lifetime, scopes or [], mcp_actor()))

    @mcp.tool(name="posture_token_create", annotations=LOCAL_STATE, tags=TAGS)
    def posture_token_create(request_id: str, signature: str | None = None) -> dict[str, Any]:
        """Issue the token an approval request names, once the approver's signature verifies. The
        token is shown once (the ledger records who got it, never the token)."""
        return _guarded(lambda: gated.token_create_confirm(ctx, request_id, signature, mcp_actor()))

    @mcp.tool(name="posture_token_revoke", annotations=LOCAL_STATE, tags=TAGS)
    def posture_token_revoke(jti: str, expires_at: str | None = None) -> dict[str, Any]:
        """Refuse a token from now on, by its id (`jti`). Narrows access: no signature needed."""

        def revoke() -> dict[str, Any]:
            from src.posture.tokens import token_revoke

            return token_revoke(ctx, jti, mcp_actor(), expires_at)

        return _guarded(revoke)

    @mcp.tool(name="posture_setup_apply_request", annotations=LOCAL_STATE, tags=TAGS)
    def posture_setup_apply_request(answers_path: str, steps: list[str] | None = None) -> dict[str, Any]:
        """Ask a person to approve running setup with this answers file (it writes posture.yaml,
        approver keys included, units and tools; `steps`: only these). `answers_path`: a file in
        <posture home>/answers (a name, or a path inside it). Check first with `posture_setup_check`.
        Signed: the answers' SHA-256, the content of every file they import (scope, known_hosts or
        host CA: used as signed, whatever the file holds later), the files posture.yaml will point at
        with their SHA-256 (checked again before setup runs) and where setup writes. User mode only.
        Show the user `answers` and the record before they sign."""
        return _guarded(lambda: gated.setup_apply_request(ctx, gated.mcp_answers_path(ctx, answers_path), steps,
                                                          mcp_actor()))  # fmt: skip

    @mcp.tool(name="posture_setup_apply", annotations=LOCAL_STATE, tags=TAGS)
    def posture_setup_apply(request_id: str, signature: str | None = None) -> dict[str, Any]:
        """Run setup with exactly the answers an approval request names, once the approver's
        signature verifies; returns setup's report."""
        return _guarded(lambda: gated.setup_apply_confirm(ctx, request_id, signature, mcp_actor()))
