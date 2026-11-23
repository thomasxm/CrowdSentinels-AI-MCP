"""Posture operations as MCP tools (owner, 2026-11-15: "everything should be known by AI via
MCP"): check-access, IR holds, tools, vulnerability data, SBOMs, network discovery, findings
sync, setup checks and approval requests, so an AI client drives what the CLI does. Steps that
contact hosts or the network run as jobs (src/posture/operations.py; follow them with
`posture_run_status`). Changing hosts (remediation) needs a person's signed approval
(src/posture/tools/remediation.py); nothing here changes a host.

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import jobs
from src.posture.service import ServiceContext
from src.posture.tools.readonly import LOCAL_READ, _guarded

EXTERNAL_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
from src.posture.tools.scan import LOCAL_STATE, mcp_actor

TAGS = {"posture", "operations"}


def _queue(ctx: ServiceContext, kind: str, **request: Any) -> dict[str, Any]:
    return jobs.queue_operation(ctx, kind, mcp_actor(), request)


def _setup_check(ctx: ServiceContext, answers_path: str | None, steps: list[str] | None) -> dict[str, Any]:
    from src.posture.gated import mcp_answers_path
    from src.posture.setup import engine
    from src.posture.setup.answers import load_answers, resolve_settings
    from src.posture.setup.steps import catalogue

    answers_file = Path(mcp_answers_path(ctx, answers_path)) if answers_path else None
    answers = load_answers(answers_file, None) if answers_file else None
    settings = resolve_settings(answers, answers_dir=answers_file.resolve().parent if answers_file else None,
                                mode_flag=None, purge=False)  # fmt: skip
    setup = engine.SetupContext.create(settings, check=True, actor=mcp_actor(), uninstall=False, lock_request=None)
    report = engine.run_setup(setup, catalogue(system=settings.mode == "system", uninstall=False),
                              only=frozenset(steps) if steps else None, skip=frozenset(), uninstall=False)  # fmt: skip
    return report


def register_operation_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    _register_access_tools(mcp, ctx)
    _register_integration_tools(mcp, ctx)
    _register_data_tools(mcp, ctx)
    _register_setup_tools(mcp, ctx)


def _register_access_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Reaching hosts, IR holds and the pinned tools."""
    from src.posture import service

    @mcp.tool(name="posture_check_access", annotations=LOCAL_STATE, tags=TAGS)
    def posture_check_access(selector: str, confirm_all: bool = False, hold_grant: str | None = None) -> dict:
        """Prove posture can reach and authenticate to the selected in-scope hosts (read-only ping
        playbooks with host-key and certificate checks; nothing changes). Hosts on an IR hold are
        not contacted unless `hold_grant` (a person-signed grant from `posture_hold_ack`) covers
        them. `all` needs `confirm_all=true`. Runs as a job: follow it with `posture_run_status`
        (the result lists each host: ok, unreachable, auth failed, refused)."""

        def queue() -> dict[str, Any]:
            from src.posture.gated import grant_holds

            held, until = grant_holds(ctx, hold_grant, selector, mcp_actor())
            return _queue(ctx, "check_access", selector=selector, confirm_all=confirm_all, acknowledged=sorted(held),
                          acknowledged_until=until)  # fmt: skip

        return _guarded(queue)

    @mcp.tool(name="posture_holds_list", annotations=LOCAL_READ, tags=TAGS)
    def posture_holds_list() -> dict[str, Any]:
        """IR host holds: hosts incident response has put under investigation (posture does not
        scan or change them without an acknowledgement)."""
        return _guarded(lambda: service.holds_list(ctx))

    @mcp.tool(name="posture_tools_list", annotations=LOCAL_READ, tags=TAGS)
    def posture_tools_list() -> dict[str, Any]:
        """The pinned scanners and content packs (Trivy, Grype, OSV-Scanner, Nuclei, checksec,
        HardeningKitty lists, Lynis, ...): version, licence, and installed, missing or tampered."""
        return _guarded(lambda: service.tools_status(ctx))


def _register_integration_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Offline bundles, the Semaphore executor, webhooks and jump-host segments."""

    @mcp.tool(name="posture_bundle_build", annotations=LOCAL_STATE, tags=TAGS)
    def posture_bundle_build(
        name: str, platform: str = "linux-x86_64", python: str = "3.13", data: bool = True,
        feeds: list[str] | None = None, ee: bool = True,
    ) -> dict[str, Any]:  # fmt: skip
        """Queue building an unsigned offline bundle under `<posture home>/bundles/<name>`: every
        locked wheel (for `python` on `platform`), posture's own wheel, the pinned scanners,
        content packs and collections, each checked against the lockfile, and a manifest of
        every file's SHA-256. A person signs it (`crowdsentinel posture bundle sign`); then it can
        be carried to a controller with no internet. `data`: also fresh vulnerability databases and
        feeds (about 1 GB); `feeds`: the opt-in feeds too (msrc for Windows, vuxml for FreeBSD); `ee`:
        the execution-environment image, built on this host with podman or docker."""
        return _guarded(lambda: _queue(ctx, "bundle_build", name=name, platform=platform, python=python, data=data,
                                       feeds=feeds or [], ee=ee))  # fmt: skip

    @mcp.tool(name="posture_bundle_verify", annotations=LOCAL_READ, tags=TAGS)
    def posture_bundle_verify(name: str) -> dict[str, Any]:
        """Check the bundle `<posture home>/bundles/<name>`: signed by one of posture.yaml's approver
        keys, every file as its manifest says, nothing missing, unlisted or linked."""
        from src.posture import bundle

        return _guarded(lambda: bundle.verify_with_approvers(ctx, bundle.home_bundle(ctx, name)))

    @mcp.tool(name="posture_executor_sync", annotations=LOCAL_STATE, tags=TAGS)
    def posture_executor_sync() -> dict[str, Any]:
        """Queue bringing the Semaphore project posture runs on (posture.yaml executor.semaphore)
        to what posture needs: its repository, environment, placeholder inventory and one template
        per playbook Semaphore runs. The SSH key there is the organisation's, never created."""
        return _guarded(lambda: _queue(ctx, "executor_sync"))

    @mcp.tool(name="posture_webhooks_status", annotations=LOCAL_READ, tags=TAGS)
    def posture_webhooks_status() -> dict[str, Any]:
        """Read-only: each webhook in posture.yaml (the organisation's systems posture tells
        about findings, approvals, rollouts, runs, scope and IR-hold events), how many events it
        received, how many wait, and its last error or next retry."""
        from src.posture import webhooks

        return _guarded(lambda: webhooks.status(ctx))

    @mcp.tool(name="posture_webhooks_deliver", annotations=LOCAL_STATE, tags=TAGS)
    def posture_webhooks_deliver(name: str | None = None, now: bool = False) -> dict[str, Any]:
        """Queue sending each webhook (or `name`) the ledger events it has not received yet;
        `now`: without waiting after a failure. Posture also does this after every command and job."""
        return _guarded(lambda: _queue(ctx, "webhooks_deliver", name=name, now=now))

    @mcp.tool(name="posture_webhook_test", annotations=LOCAL_STATE, tags=TAGS)
    def posture_webhook_test(name: str) -> dict[str, Any]:
        """Queue a test event to webhook `name` (it must subscribe to `test`), recorded in the
        ledger, to check its URL, TLS and signature."""
        return _guarded(lambda: _queue(ctx, "webhook_test", name=name))

    @mcp.tool(name="posture_executor_status", annotations=EXTERNAL_READ, tags=TAGS)
    def posture_executor_status() -> dict[str, Any]:
        """Read-only: is the Semaphore project ready for posture's runs (the key there, posture's
        objects as a sync leaves them, run inventories left behind)?"""
        from src.posture.config.loader import load_posture_config
        from src.posture.executors import semaphore_sync

        return _guarded(lambda: semaphore_sync.status(load_posture_config(ctx.home).config.executor.semaphore))

    @mcp.tool(name="posture_segments_status", annotations=LOCAL_READ, tags=TAGS)
    def posture_segments_status() -> dict[str, Any]:
        """Read-only, no connection: the network zones posture reaches through a jump host
        (posture.yaml segments), each with its jump host and what would stop a run through it
        (the jump host's key not in posture's known_hosts, its key file missing or readable by
        others). `posture_inventory_resolve` shows each admitted host's route."""
        from src.posture import segments

        return _guarded(lambda: segments.status(ctx))


def _register_data_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Installing tools, vulnerability data, stored SBOMs, network discovery and findings sync."""

    @mcp.tool(name="posture_tools_install", annotations=LOCAL_STATE, tags=TAGS)
    def posture_tools_install(tools: list[str]) -> dict[str, Any]:
        """Install pinned tools or content packs by name (from `posture_tools_list`): downloaded
        from upstream or the configured mirror and kept only if the SHA-256 matches the lockfile.
        Runs as a job."""
        return _guarded(lambda: _queue(ctx, "tools_install", tools=tools))

    @mcp.tool(name="posture_data_status", annotations=LOCAL_READ, tags=TAGS)
    def posture_data_status() -> dict[str, Any]:
        """Vulnerability data: the scanners' databases and the feeds (KEV, EPSS, Vulnrichment,
        end-of-life, Microsoft, FreeBSD VuXML), when each was built and whether it is fresh."""

        def read() -> dict[str, Any]:
            from src.posture.data.commands import data_status

            return data_status(ctx)

        return _guarded(read)

    @mcp.tool(name="posture_data_refresh", annotations=LOCAL_STATE, tags=TAGS)
    def posture_data_refresh(parts: list[str] | None = None, feeds: list[str] | None = None) -> dict[str, Any]:
        """Refresh vulnerability data: `parts` `databases` and/or `feeds` (default both), or only
        the named `feeds` (e.g. `msrc`, `vuxml`, which are opt-in). Can take minutes. Runs as a job."""
        return _guarded(lambda: _queue(ctx, "data_refresh", parts=parts, feeds=feeds))

    @mcp.tool(name="posture_sbom_list", annotations=LOCAL_READ, tags=TAGS)
    def posture_sbom_list() -> dict[str, Any]:
        """Stored host inventories (SBOMs) from earlier scans, per host and scanner."""

        def read() -> dict[str, Any]:
            from src.posture import rematch

            return rematch.sbom_list(ctx)

        return _guarded(read)

    @mcp.tool(name="posture_sbom_rematch", annotations=LOCAL_STATE, tags=TAGS)
    def posture_sbom_rematch(hosts: list[str] | None = None, scanners: list[str] | None = None) -> dict[str, Any]:
        """Re-match stored SBOMs against today's vulnerability data without contacting any host
        (`hosts`: names, default every stored one; `scanners`: trivy and/or grype). Runs as a job."""
        return _guarded(lambda: _queue(ctx, "sbom_rematch", hosts=hosts, scanners=scanners))

    @mcp.tool(name="posture_network_discover", annotations=LOCAL_STATE, tags=TAGS)
    def posture_network_discover() -> dict[str, Any]:
        """Ping-sweep posture.yaml's `network.discovery_cidrs` (inside the scope, only when the
        scope allows network scanning) and report addresses in no inventory as findings. Runs as
        a job."""
        return _guarded(lambda: _queue(ctx, "network_discover"))

    @mcp.tool(name="posture_findings_sync", annotations=LOCAL_STATE, tags=TAGS)
    def posture_findings_sync(full: bool = False) -> dict[str, Any]:
        """Send findings to the configured Elasticsearch store (changed ones; `full` resends all).
        Runs as a job."""
        return _guarded(lambda: _queue(ctx, "findings_sync", full=full))


def _register_setup_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Setup in check mode, and this caller's approval requests."""

    @mcp.tool(name="posture_setup_check", annotations=LOCAL_READ, tags=TAGS)
    def posture_setup_check(answers_path: str | None = None, steps: list[str] | None = None) -> dict[str, Any]:
        """What `crowdsentinel posture setup` would change, in check mode (nothing is written):
        each step's state and pending changes, optionally against an answers file in <posture
        home>/answers. Applying it changes posture's own configuration, approver keys included: ask
        a person with `posture_setup_apply_request`, then `posture_setup_apply`."""
        return _guarded(lambda: _setup_check(ctx, answers_path, steps))

    @mcp.tool(name="posture_approval_cancel", annotations=LOCAL_STATE, tags=TAGS)
    def posture_approval_cancel(request_id: str) -> dict[str, Any]:
        """Withdraw one of this caller's approval requests before it is used (each caller may have a
        few waiting at a time)."""

        def cancel() -> dict[str, Any]:
            from src.posture import approval_gate

            return approval_gate.cancel(ctx.home, request_id, mcp_actor(), ctx.now())

        return _guarded(cancel)

    @mcp.tool(name="posture_approval_requests", annotations=LOCAL_READ, tags=TAGS)
    def posture_approval_requests() -> dict[str, Any]:
        """This caller's approval requests waiting for a person's signature (any gated request:
        remediation approval, scope import, hold acknowledgement, token, setup), and whether each
        is signed yet (then the matching confirm tool carries it out; only this caller can)."""

        def read() -> dict[str, Any]:
            from src.posture import approval_gate

            mine = mcp_actor()
            return {"requests": [r for r in approval_gate.pending(ctx.home, ctx.now()) if r["requested_by"] == mine]}

        return _guarded(read)


IMPORT_NAME = r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}\.(json|xml|csv|CSV)"


def _import_path(ctx: ServiceContext, name: str) -> Path:
    """A batch file in `<home>/imports/` (the only place an MCP client may import from)."""
    import re

    from src.posture.errors import PostureError
    from src.posture.home import ensure_private_dir

    if not re.fullmatch(IMPORT_NAME, name or ""):
        raise PostureError(
            "file: a .json batch, .xml PingCastle or .csv Locksmith report name in <posture home>/imports/ (no paths)"
        )
    return ensure_private_dir(ctx.home.root / "imports") / name


def register_findings_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    from src.posture import service

    @mcp.tool(name="posture_finding_show", annotations=LOCAL_READ, tags=TAGS)
    def posture_finding_show(fingerprint: str) -> dict[str, Any]:
        """One finding by fingerprint (or a unique prefix of 12+ characters): its sources, history,
        risk (KEV, EPSS, SSVC, due date), the observation each scanner made, and its fix
        (`remediation`: the change, the commands, the `remediate_plan` call that makes it)."""
        return _guarded(lambda: service.finding_with_fix(ctx, fingerprint))

    @mcp.tool(name="posture_findings_import", annotations=LOCAL_STATE, tags=TAGS)
    def posture_findings_import(
        file: str,
        format: str = "batch",
        domain: str | None = None,
        complete: bool = False,
        observed_at: str | None = None,
    ) -> dict[str, Any]:
        """Import from `<posture home>/imports/<file>`: a findings batch (`format` batch, posture's
        JSON, e.g. from another scanner's converter), a PingCastle health-check report the user
        ran (`format` pingcastle, ad_hc_<domain>.xml: one finding per risk rule under ad:<domain>),
        or a Locksmith AD CS CSV (`format` locksmith, with `domain` the forest it covers and
        `observed_at` when it ran, ISO 8601 with a zone: ask the person who ran it; `complete` only
        if they say it was a full -Scans All run, which then retires Locksmith findings it no
        longer lists). The domain must be one the inventory names. Validated, ledgered, then
        synced if a store is set."""
        return _guarded(lambda: service.findings_import(ctx, _import_path(ctx, file), mcp_actor(), format,
                                                        domain=domain, complete=complete,
                                                        observed_at=observed_at))  # fmt: skip
