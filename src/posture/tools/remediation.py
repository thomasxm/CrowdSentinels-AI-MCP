"""Remediation tools: registered only when posture.yaml enables remediation.

An MCP client drives the whole flow: plan, read plans, request approval, approve with the
approver's signature, apply, follow and verify, reject. Approval itself stays a person's: the
client asks (`remediate_approval_request`), the person holding an approver key signs exactly that
plan and hash, and `remediate_approve` records it only when the signature verifies against
`remediation.approver_keys` (src/posture/approval_gate.py), so the LLM never decides what changes
on a host. Steps that contact hosts run as jobs (follow them with `posture_run_status`), each in
the ledger with the caller.

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import jobs
from src.posture.remediation import commands
from src.posture.service import ServiceContext
from src.posture.tools.readonly import LOCAL_READ, _guarded
from src.posture.tools.scan import LOCAL_STATE, mcp_actor

# Queues a job that changes hosts, and only as an approved plan says.
HOST_CHANGE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)
TAGS = {"posture", "remediation"}


def _apply_gate(ctx: ServiceContext, plan_id: str) -> None:
    """Refuse at once what the job would refuse (it checks everything again when it runs)."""
    from src.posture.config.loader import load_posture_config
    from src.posture.remediation import apply

    plan, _ = apply._gate(ctx, plan_id, load_posture_config(ctx.home).config)
    ready = [e["name"] for e in plan["hosts"] if e["status"] == "ready"]
    _, _, problems = apply._current(ctx, plan, ready)
    if problems:
        raise apply.PostureError(f"apply of {plan_id} refused: " + "; ".join(problems))


def _without_scripts(shown: dict[str, Any]) -> dict[str, Any]:
    """Host-generated script text never enters the LLM's context (it could carry instructions)."""
    hosts = []
    for entry in shown["plan"]["hosts"]:
        script, undo, shown_entry = entry.get("script"), entry.get("undo"), dict(entry)
        if script:
            shown_entry |= {"script": None, "script_lines": script.count("\n"),
                            "script_note": "host-generated text, withheld here: review it on the controller"}  # fmt: skip
        if undo:  # a host-fix plan's undo names host paths too
            shown_entry |= {"undo": None, "undo_lines": undo.count("\n")}
        if entry.get("changes"):  # the edits' diffs: host text
            shown_entry |= {"changes": None, "changes_count": len(entry["changes"])}
        hosts.append(shown_entry)
    return {**shown, "plan": {**shown["plan"], "hosts": hosts}}


def register_remediation_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    _register_plan_tools(mcp, ctx)
    _register_apply_tools(mcp, ctx)
    _register_approval_tools(mcp, ctx)


def _register_plan_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Making plans and reading them."""

    @mcp.tool(name="remediate_plan", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_plan(  # noqa: PLR0913 - an MCP tool: its parameters are the tool's input schema
        selector: str,
        confirm_all: bool = False,
        kev_only: bool = False,
        decisions: list[str] | None = None,
        due_within_days: int | None = None,
        severities: list[str] | None = None,
        fingerprints: list[str] | None = None,
        layer: str = "os_packages",
        hold_grant: str | None = None,
    ) -> dict[str, Any]:
        """Plan fixes for the selected hosts. `layer`: `os_packages` (default: package updates for
        findings that have a fix) or `config` (failed OpenSCAP rules, with the bash remediation the
        host's own OpenSCAP generates, failed rules only; the plan holds the exact script) or `integrity` (fix what posture's own Linux
        checks found, never deleting: set-id and write bits removed; autostart entries, trust files and
        programs no package installed quarantined; files that differ from their package put back from
        it; cron lines, root's keys, sudo rules, PAM lines, apt/dnf options and sshd settings disabled
        or set, each edit proved with the scanner's own code; accounts locked or taken out of admin
        groups; clear-text services stopped. The plan holds the exact fix and undo scripts per host,
        and `remediate_rollback` makes the undo a plan of its own; `posture_fix_guidance` says which
        findings it covers; on Windows hosts it disables what starts an unsigned or replaced program
        and moves it aside, has System File Checker restore a protected one, takes write from
        accounts that are not administrators and removes redirects, in PowerShell with an undo; a
        plan holds hosts of one platform). `config` on Windows hosts sets the baseline's failed
        registry checks to their recommended values (with the old values kept for the undo) or `onboard` (prepare
        targets as the organisation's admin account, posture_onboard_user: the scan and patch accounts, their
        keys, sudo rules, the SSH user CA; the plan holds the exact script per host). Package plans: findings that have a fix (narrow with KEV,
        SSVC decisions, a due date, severities or finding fingerprints). Runs as a job: a check-mode
        run per host (only package metadata is refreshed; nothing is installed). The result has a
        `plan_id` and `sha256`: show the user the plan (`remediate_plan_show`), then ask for approval
        (`remediate_approval_request`): a person signs it, this server never approves on its own.
        `all` needs `confirm_all=true`. Hosts on an IR hold are planned only with `hold_grant` (a
        person-signed grant from `posture_hold_ack`, asked for by this caller)."""

        def queue() -> dict[str, Any]:
            from src.posture.gated import grant_holds
            from src.posture.remediation.planner import Criteria

            jobs._check_selector(selector, confirm_all)
            criteria = Criteria(kev_only, tuple(decisions or ()), due_within_days, tuple(severities or ()),
                                tuple(fingerprints or ()))  # fmt: skip
            if layer not in {"os_packages", "os_patches", "config", "integrity", "onboard"}:
                raise jobs.JobError("layer: os_packages, os_patches (Windows updates), config, integrity or onboard")
            actor = mcp_actor()
            held, until = grant_holds(ctx, hold_grant, selector, actor)
            return jobs.queue_remediation(ctx, "remediate_plan", actor, selector=selector, criteria=criteria.to_dict(),
                                          layer=layer, acknowledged=sorted(held), acknowledged_until=until)  # fmt: skip

        return _guarded(queue)

    @mcp.tool(name="remediate_list", annotations=LOCAL_READ, tags=TAGS)
    def remediate_list() -> dict[str, Any]:
        """Stored plans, newest first: state (pending_approval, approved, rejected, expired,
        tampered), ready hosts, package count, SHA-256."""
        return _guarded(lambda: commands.list_plans(ctx))

    @mcp.tool(name="remediate_plan_show", annotations=LOCAL_READ, tags=TAGS)
    def remediate_plan_show(plan_id: str) -> dict[str, Any]:
        """One plan: per host the exact package versions, dependencies, findings it fixes, refusals and
        pre-check results; its SHA-256 and approval state. A configuration plan's script is not shown
        here (host-generated text): its sha256, size and rules are; the approver reads it on the
        controller (`crowdsentinel posture remediate show <plan_id> --script <host>`)."""
        return _guarded(lambda: _without_scripts(commands.show(ctx, plan_id)))

    @mcp.tool(name="remediate_status", annotations=LOCAL_READ, tags=TAGS)
    def remediate_status(plan_id: str) -> dict[str, Any]:
        """A plan's state and, once applied, the outcome per host (applied, failed, untouched,
        unknown, not_started), whether the apply halted, and reboot needs (posture never reboots)."""

        def read() -> dict[str, Any]:
            from src.posture.cli_remediate import status

            return status(ctx, plan_id)

        return _guarded(read)


def _register_apply_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Running an approved plan, checking it and planning its rollback (each a job)."""

    @mcp.tool(name="remediate_apply", annotations=HOST_CHANGE, tags=TAGS)
    def remediate_apply(plan_id: str) -> dict[str, Any]:
        """Apply a plan a person has approved: installs exactly its package versions on its hosts,
        in batches, with health checks, halting on failures. Refused unless approved, never applied
        before, inside a maintenance window, outside freezes, and the hosts are unchanged and not on
        an IR hold. Runs as a job; follow it with `posture_run_status`, then `remediate_verify`."""

        def queue() -> dict[str, Any]:
            _apply_gate(ctx, plan_id)
            return jobs.queue_remediation(ctx, "remediate_apply", mcp_actor(), plan_id=plan_id)

        return _guarded(queue)

    @mcp.tool(name="remediate_verify", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_verify(plan_id: str) -> dict[str, Any]:
        """Rescan (read-only) the hosts an applied plan changed and report which of its findings
        are now fixed. Runs as a job; follow it with `posture_run_status`."""
        return _guarded(lambda: jobs.queue_remediation(ctx, "remediate_verify", mcp_actor(), plan_id=plan_id))

    @mcp.tool(name="remediate_rollback", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_rollback(plan_id: str) -> dict[str, Any]:
        """Plan putting back the package versions an applied plan replaced (check mode only). The
        result is a new plan of kind `rollback`; like any plan, a person must approve it
        (`remediate_approval_request`) before `remediate_apply` can run it. Runs as a job."""
        return _guarded(lambda: jobs.queue_remediation(ctx, "remediate_rollback", mcp_actor(), plan_id=plan_id))


def _register_approval_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Asking a person to approve, recording a verified approval, ITSM tickets and rejection."""

    @mcp.tool(name="remediate_approval_request", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_approval_request(plan_id: str, sha256: str) -> dict[str, Any]:
        """Ask a person to approve exactly this plan (`sha256` from `remediate_plan_show`). Returns a
        one-use `request_id` (valid 30 minutes) and the exact record to sign: show the user the
        plan, its hosts and changes, and the two ways to sign (`sign_on_controller`:
        `crowdsentinel posture approvals sign <request_id> --key <their approver key>`;
        `sign_anywhere`: `ssh-keygen -Y sign` on the record). Then call `remediate_approve`. Nothing
        is approved here. For a configuration plan the approver reads the script on the controller
        first (`crowdsentinel posture remediate show <plan_id> --script <host>`). Needs
        `remediation.approver_keys`."""

        def ask() -> dict[str, Any]:
            row = commands.approval_request(ctx, plan_id, sha256, mcp_actor())
            document = commands.show(ctx, plan_id)["plan"]
            note = (f"{document.get('kind')} plan: the approver reviews each host's script (it runs as root) on the "
                    "controller before signing" if document.get("kind") in ("config", "hostfix", "onboard") else None)  # fmt: skip
            return {**row, "review": note}

        return _guarded(ask)

    @mcp.tool(name="remediate_approve", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_approve(request_id: str, signature: str | None = None) -> dict[str, Any]:
        """Approve the plan an approval request names, with the approver's SSH signature over its
        record: `signature` (the armoured text `ssh-keygen -Y sign` printed, if the person gave it to
        you), or none when they signed on the controller with `posture approvals sign`. Recorded only
        if the signature verifies against remediation.approver_keys and the plan is unchanged; the
        request is then used up. After this, `remediate_apply` can run the plan."""
        return _guarded(lambda: commands.approve_requested(ctx, request_id, signature, mcp_actor()))

    @mcp.tool(name="remediate_ticket", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_ticket(plan_id: str, sha256: str) -> dict[str, Any]:
        """With remediation.approval_backend itsm_webhook: open the change ticket for exactly this
        plan and SHA-256 in the organisation's ITSM tool, which is where it is approved or rejected
        (by people, never here). Once per plan; again returns the same ticket."""
        return _guarded(lambda: commands.ticket(ctx, plan_id, sha256, mcp_actor()))

    @mcp.tool(name="remediate_ticket_sync", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_ticket_sync(plan_id: str | None = None) -> dict[str, Any]:
        """Read change tickets' decisions from the ITSM tool (one plan, or every pending plan with a
        ticket): approved records the approval only if the ticket names the plan's exact hash;
        rejected rejects the plan; pending changes nothing. `remediate_apply` reads it too."""
        return _guarded(lambda: commands.ticket_sync(ctx, plan_id, mcp_actor()))

    @mcp.tool(name="remediate_reject", annotations=LOCAL_STATE, tags=TAGS)
    def remediate_reject(plan_id: str, reason: str) -> dict[str, Any]:
        """Reject a pending plan (it can never be approved or applied afterwards). `reason` is
        recorded in the ledger."""
        return _guarded(lambda: commands.reject(ctx, plan_id, reason, mcp_actor()))
