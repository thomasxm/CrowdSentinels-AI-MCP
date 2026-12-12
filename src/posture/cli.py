"""`crowdsentinel posture ...`, mounted into the main CLI by src/cli/main.py.

Imports only the standard library at module level, so the IR CLI keeps working when the
posture extra is not installed (enforced by tests/posture/test_boundaries.py).

Exit codes: 0 ok; 1 not ready (doctor) or no usable scope (scope show); 2 usage/config error.
`posture setup` has its own: 0 converged, 1 failed or locked, 2 usage, 3 preflight,
4 manual actions outstanding, 10 check found pending changes.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

EXIT_OK, EXIT_NOT_READY, EXIT_USAGE = 0, 1, 2
EXTRA_HINT = "install the posture extra: pip install 'crowdsentinel-mcp-server[posture]' (Python >= 3.11)"


class _TenantAction(argparse.Action):
    """`posture --tenant NAME`: every command (and every job it starts) works in that team's home."""

    def __call__(self, parser: Any, namespace: Any, value: Any, _option_string: Any = None) -> None:
        import os

        from src.posture.home import ENV_TENANT, TENANT_NAME

        if not TENANT_NAME.fullmatch(str(value)):
            parser.error(f"--tenant {str(value)[:64]!r}: lowercase letters, digits, - and _ (at most 63)")
        os.environ[ENV_TENANT] = str(value)
        setattr(namespace, self.dest, value)


def register(subparsers: Any, output_parent: argparse.ArgumentParser) -> None:
    posture = subparsers.add_parser(
        "posture",
        help="Posture: vulnerability/misconfiguration scanning and patching (separate from IR)",
        description="Posture toolset. Nothing here touches a host outside the imported scope.",
    )
    posture.set_defaults(func=_print_help(posture))
    posture.add_argument("--tenant", action=_TenantAction, metavar="NAME",
                         help="a team's own posture home (<home>/tenants/NAME): its scope, inventory, keys, "
                         "approvals, ledger and findings; default: the controller's own home")  # fmt: skip
    commands = posture.add_subparsers(
        dest="posture_command",
        metavar="{setup,doctor,watch,scope,inventory,check-access,scan,sbom,data,jobs,leads,holds,findings,token,network,"
        "remediate,approvals,upstream,bloodhound,bundle,executor,tools}",
    )

    _register_setup(commands, output_parent)
    _register_quickstart(commands, output_parent)

    doctor = commands.add_parser("doctor", parents=[output_parent], help="Readiness checks (exit 1 if not ready)")
    doctor.set_defaults(func=_cmd_doctor)

    watch = commands.add_parser(
        "watch",
        help="Every posture MCP tool call, live (its log)",
        description="Follow the posture MCP server's log and show each tool call (>>>) and result (<<<) "
        "as it happens: the last few first, then each new one (as scripts/posture-mcp.sh watch).",
    )
    from src.shared.watch import add_arguments as add_watch_arguments

    add_watch_arguments(watch, "$CROWDSENTINEL_POSTURE_LOG_FILE, else <posture home>/logs/mcp-server.log")
    watch.set_defaults(func=_cmd_watch)

    _register_scope(commands, output_parent)
    _register_inventory(commands, output_parent)
    _register_check_access(commands, output_parent)
    _register_scan(commands, output_parent)
    _register_jobs(commands, output_parent)
    _register_leads(commands, output_parent)
    _register_holds(commands, output_parent)
    _register_findings(commands, output_parent)
    _register_token(commands, output_parent)
    _register_network(commands, output_parent)
    _register_modules(commands, output_parent)
    _register_tools(commands, output_parent)


def _register_scope(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    scope = commands.add_parser("scope", help="Rules of engagement (scope.yaml)")
    scope.set_defaults(func=_print_help(scope))
    scope_commands = scope.add_subparsers(dest="scope_command", metavar="{show,import}")
    show = scope_commands.add_parser("show", parents=[output_parent], help="Show the installed scope")
    show.set_defaults(func=_cmd_scope_show)
    load = scope_commands.add_parser("import", parents=[output_parent], help="Validate and install a scope file")
    load.add_argument("file", type=Path, help="scope.yaml written and signed off by the approving authority")
    load.set_defaults(func=_cmd_scope_import)


def _register_inventory(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    inventory = commands.add_parser("inventory", help="Inventory resolution through the scope guard")
    inventory.set_defaults(func=_print_help(inventory))
    inventory_commands = inventory.add_subparsers(dest="inventory_command", metavar="{resolve}")
    resolve = inventory_commands.add_parser("resolve", parents=[output_parent], help="Which hosts a selector reaches")
    resolve.add_argument("selector", help="all | group:<name> | host:<name> | handoff:<id> (an IR handoff's hosts)")
    resolve.set_defaults(func=_cmd_inventory_resolve)


def _register_check_access(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    access = commands.add_parser(
        "check-access",
        parents=[output_parent],
        help="Read-only reach/authenticate check on in-scope hosts (exit 1 unless every host is ok)",
    )
    access.add_argument("selector", help="all | group:<name> | host:<name> | handoff:<id> (an IR handoff's hosts)")
    access.add_argument(
        "--ack-hold",
        action="append",
        default=[],
        metavar="INVESTIGATION_ID",
        help="acknowledge IR holds of this investigation for this run, typed again at an interactive terminal "
        "(repeatable; recorded in the ledger; only without approver keys, and it stops slips, not a determined "
        "shell). With approver keys set, holds are acknowledged by signature: --hold-grant",
    )
    access.add_argument(
        "--hold-grant", metavar="GRANT_ID", help="IR holds an approver acknowledged (`approvals request hold-ack`)"
    )
    access.set_defaults(func=_cmd_check_access)


def _register_holds(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    holds = commands.add_parser("holds", help="IR host holds (read-only: IR records and releases them)")
    holds.set_defaults(func=_print_help(holds))
    holds_commands = holds.add_subparsers(dest="holds_command", metavar="{list}")
    holds_list = holds_commands.add_parser("list", parents=[output_parent], help="Holds IR has recorded")
    holds_list.set_defaults(func=_cmd_holds_list)


def _register_network(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    net = commands.add_parser("network", help="Network view beyond the inventory")
    net.set_defaults(func=_print_help(net))
    net_commands = net.add_subparsers(dest="network_command", metavar="{discover}")
    discover = net_commands.add_parser(
        "discover", parents=[output_parent], help="Sweep network.discovery_cidrs for hosts in no inventory"
    )
    discover.set_defaults(func=_cmd_network_discover)


def _register_modules(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    """The commands that live in their own cli_* modules."""
    from src.posture import cli_remediate

    cli_remediate.register(commands, output_parent)
    from src.posture import cli_approvals

    cli_approvals.register(commands, output_parent)
    from src.posture import cli_upstreams

    cli_upstreams.register(commands, output_parent)
    from src.posture import cli_bloodhound

    cli_bloodhound.register(commands, output_parent)
    from src.posture import cli_bundle

    cli_bundle.register(commands, output_parent)
    from src.posture import cli_executor, cli_segments

    cli_executor.register(commands, output_parent)
    cli_segments.register(commands, output_parent)
    from src.posture import cli_exceptions, cli_export, cli_fleet, cli_handoff, cli_tenants, cli_webhooks

    cli_export.register(commands, output_parent)
    cli_webhooks.register(commands, output_parent)
    cli_tenants.register(commands, output_parent)
    cli_handoff.register(commands, output_parent)
    cli_fleet.register(commands, output_parent)
    cli_exceptions.register(commands, output_parent)


def _register_tools(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    tools = commands.add_parser("tools", help="Pinned, hash-verified scanner binaries (tool store)")
    tools.set_defaults(func=_print_help(tools))
    tool_commands = tools.add_subparsers(dest="tools_command", metavar="{list,install,verify}")
    listing = tool_commands.add_parser("list", parents=[output_parent], help="Lockfile tools and their state")
    listing.set_defaults(func=_cmd_tools_list)
    install = tool_commands.add_parser("install", parents=[output_parent], help="Download, verify and install")
    install.add_argument("tools", nargs="*", help="tool ids (default: every bundled tool in the lockfile)")
    install.set_defaults(func=_cmd_tools_install)
    verify = tool_commands.add_parser(
        "verify", parents=[output_parent], help="Re-hash installed tools (exit 1 if tampered)"
    )
    verify.set_defaults(func=_cmd_tools_verify)


OPERATOR_ENV = "CROWDSENTINEL_POSTURE_OPERATOR"  # set by the system-mode operator entry point


def _administrator_only(what: str) -> int | None:
    """EXIT_USAGE when an operator, through the system-mode wrapper, asks for an administrator
    action. Sudo resets the environment, so an operator cannot clear the marker."""
    if os.environ.get(OPERATOR_ENV):
        print(f"Error: {what} is an administrator action: as root, use crowdsentinel-posture-admin", file=sys.stderr)
        return EXIT_USAGE
    return None


def _actor() -> str:
    from src.posture.actors import local_actor

    return local_actor()


def _step_names(value: str) -> frozenset[str]:
    names = frozenset(part.strip() for part in value.split(",") if part.strip())
    if not names:
        raise argparse.ArgumentTypeError("name at least one step")
    return names


def _register_setup(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    setup = commands.add_parser(
        "setup",
        parents=[output_parent],
        help="Install and enable posture on this controller (safe to re-run)",
        description="Converge this controller to the declared posture state. A re-run changes nothing "
        "when the host already matches. Secrets are never read from the answers file.",
    )
    setup.add_argument("--answers", type=Path, metavar="FILE", help="answers file (setup.answers.yaml)")
    setup.add_argument("--bundle", type=Path, metavar="DIR", help="install offline from this signed bundle")
    setup.add_argument("--bundle-pubkey", type=Path, metavar="FILE", help="the public key the bundle was signed with")
    setup.add_argument("--mode", choices=["user", "system"], help="user (default): per-user install, no root")
    setup.add_argument(
        "--non-interactive", action="store_true", help="never prompt (setup asks nothing; accepted for setup.sh)"
    )
    setup.add_argument(
        "--check", "--dry-run", dest="check", action="store_true", help="probe only; exit 10 if changes are pending"
    )
    setup.add_argument("--diff", action="store_true", help="also print file diffs (table/summary output)")
    setup.add_argument("--json", action="store_true", help="same as -o json")
    operation = setup.add_mutually_exclusive_group()
    operation.add_argument(
        "--uninstall", action="store_true", help="remove what setup created (keeps the posture home)"
    )
    operation.add_argument(
        "--rollback",
        action="store_const",
        const="rollback",
        dest="lock_request",
        help="tools and collections back to the generation before the newest (pinned until --upgrade)",
    )
    operation.add_argument(
        "--upgrade",
        action="store_const",
        const="upgrade",
        dest="lock_request",
        help="leave a rollback pin and converge to this release's lockfile",
    )
    setup.add_argument("--purge", action="store_true", help="with --uninstall: also remove the posture home")
    setup.add_argument("--yes", action="store_true", help="confirm destructive actions (required by --purge)")
    setup.add_argument(
        "--steps", type=_step_names, metavar="A,B", help="run only these steps (dependencies are probed)"
    )
    setup.add_argument("--skip-steps", type=_step_names, default=frozenset(), metavar="A,B", help="skip these steps")
    setup.set_defaults(func=_cmd_setup)


def _register_quickstart(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    quick = commands.add_parser(
        "quickstart",
        parents=[output_parent],
        help="First-run wizard: answer a few questions, write scope.yaml + setup.answers.yaml, then set up",
        description="Ask a short series of questions, write the two source-of-truth files from the answers "
        "(scope.yaml and setup.answers.yaml), then import the scope and converge the controller. Re-running "
        "setup changes nothing already in place. No host is contacted and no secret is read here.",
    )
    quick.add_argument(
        "--out", type=Path, default=Path("posture-config"), metavar="DIR", help="where to write the two files"
    )
    quick.add_argument("--write-only", action="store_true", help="write the files and stop (do not import/set up)")
    quick.add_argument("--yes", action="store_true", help="apply without the final confirmation prompt")
    quick.set_defaults(func=_cmd_quickstart)


def _register_scan(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    scan = commands.add_parser(
        "scan",
        parents=[output_parent],
        help="Read-only scan of in-scope hosts (Linux, FreeBSD, Windows; Active Directory through a Windows "
        "host): OS package vulnerabilities, configuration, hardening, network and more (--layer)",
    )
    scan.add_argument("selector", help="all | group:<name> | host:<name> | handoff:<id> (an IR handoff's hosts)")
    scan.add_argument("--scanner", action="append", choices=["trivy", "grype"], help="(repeatable; default both)")
    scan.add_argument(
        "--layer",
        action="append",
        choices=[
            "os_packages",
            "integrity",
            "config",
            "network",
            "kernel",
            "systemd",
            "binaries",
            "lynis",
            "ad",
            "bloodhound",
            "triage",
            "services",
        ],
        help="os_packages (CVEs; on Linux also the full software inventory: posture's pinned Syft, run from a"
        " temporary directory it removes, matched here into app_dependencies), integrity (integrity and hardening checks) and/or config (OpenSCAP benchmark"
        " with the host's own SCAP Security Guide content; on Windows hosts HardeningKitty's Microsoft security"
        " baseline or CIS list for the release, from registry values read here) and/or network (nmap from here, if the scope allows"
        " network scanning) and/or kernel (kernel-hardening-checker on what the host's kernel reports)"
        " and/or systemd (systemd-analyze security: running services with little sandboxing) and/or binaries"
        " (checksec on service executables and setuid/setgid files) and/or lynis (posture's pinned Lynis, run"
        " unprivileged from a temporary directory it removes) and/or ad (Active Directory posture read over LDAP"
        " from a domain-joined Windows host as its scan identity: Kerberoastable and AS-REP-roastable accounts,"
        " delegation, krbtgt age, LAPS, ...) and/or bloodhound (posture's pinned SharpHound, DCOnly, on one"
        " Windows host per domain, its collection uploaded to your BloodHound CE) and/or services (posture's pinned"
        " Nuclei, its no-login network checks only, run on each host against its own listening sockets from a"
        " temporary directory it removes: no traffic leaves the host); repeatable; default os_packages",
    )
    scan.add_argument("--ack-hold", action="append", default=[], metavar="INVESTIGATION_ID", help="as for check-access")
    scan.add_argument("--hold-grant", metavar="GRANT_ID", help="as for check-access")
    scan.set_defaults(func=_cmd_scan)
    sbom = commands.add_parser("sbom", help="Stored host inventories (SBOMs) and re-matching them")
    sbom.set_defaults(func=_print_help(sbom))
    sbom_sub = sbom.add_subparsers(dest="sbom_command", metavar="{list,rematch}")
    listing = sbom_sub.add_parser("list", parents=[output_parent], help="Stored inventories, their age and OS")
    listing.set_defaults(func=_cmd_sbom_list)
    rematch = sbom_sub.add_parser(
        "rematch", parents=[output_parent], help="Re-match stored inventories against today's data (no host login)"
    )
    rematch.add_argument("--host", action="append", default=[], metavar="NAME", help="(repeatable; default all)")
    rematch.add_argument("--scanner", action="append", choices=["trivy", "grype"], help="(repeatable; default both)")
    rematch.set_defaults(func=_cmd_sbom_rematch)
    data = commands.add_parser("data", help="Vulnerability databases scans match against")
    data.set_defaults(func=_print_help(data))
    sub = data.add_subparsers(dest="data_command", metavar="{status,refresh}")
    status = sub.add_parser("status", parents=[output_parent], help="Age of each database (exit 1 if any is stale)")
    status.set_defaults(func=_cmd_data_status)
    refresh = sub.add_parser(
        "refresh", parents=[output_parent], help="Download the latest databases and feeds (administrators)"
    )
    refresh.add_argument(
        "--only", choices=["databases", "feeds"],
        help="the scanners' databases, or the feeds (KEV, EPSS, Vulnrichment, endoflife, msrc, vuxml)",
    )  # fmt: skip
    refresh.add_argument(
        "--feed", action="append", choices=["kev", "epss", "vulnrichment", "endoflife", "msrc", "vuxml"],
        help="refresh only this feed (repeatable; implies --only feeds), e.g. msrc for Windows hosts, vuxml for "
        "FreeBSD hosts",
    )  # fmt: skip
    refresh.set_defaults(func=_cmd_data_refresh)


def _register_jobs(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    jobs = commands.add_parser("jobs", help="Scans started from MCP: list, show, cancel")
    jobs.set_defaults(func=_print_help(jobs))
    sub = jobs.add_subparsers(dest="jobs_command", metavar="{list,show,cancel}")
    listing = sub.add_parser("list", parents=[output_parent], help="Recent jobs, newest first")
    listing.add_argument("--limit", type=int, default=20)
    listing.set_defaults(
        func=lambda a: _run(a, "jobs", lambda _s, ctx: _jobs().list_jobs(ctx, a.limit), lambda _d: True)
    )
    show = sub.add_parser("show", parents=[output_parent], help="One job and its outcome")
    show.add_argument("job_id")
    show.set_defaults(func=lambda a: _run(a, "job", lambda _s, ctx: _jobs().status(ctx, a.job_id), lambda _d: True))
    cancel = sub.add_parser("cancel", parents=[output_parent], help="Cancel a queued or running job")
    cancel.add_argument("job_id")
    cancel.set_defaults(func=_cmd_jobs_cancel)
    queue = sub.add_parser("run-queue", parents=[output_parent], help=argparse.SUPPRESS)  # the worker
    queue.set_defaults(func=lambda a: _run(a, "jobs_run", lambda _s, ctx: _jobs().run_queue(ctx), lambda _d: True))
    one = sub.add_parser("run-one", parents=[output_parent], help=argparse.SUPPRESS)  # one job, own process group
    one.add_argument("job_id")
    one.set_defaults(
        func=lambda a: _run(
            a, "job", lambda _s, ctx: _jobs().run_one(ctx, a.job_id), lambda d: d["status"] == "finished"
        )
    )


def _register_leads(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    leads = commands.add_parser("leads", help="Integrity leads for IR (posture leads, not evidence)")
    leads.set_defaults(func=_print_help(leads))
    sub = leads.add_subparsers(dest="leads_command", metavar="{export}")
    export = sub.add_parser(
        "export", parents=[output_parent], help="Write the integrity findings as an IR handoff file"
    )
    export.add_argument("--file", type=Path, help="where to write it (default: <home>/exports/leads-<time>.json)")
    export.set_defaults(func=_cmd_leads_export)


def _cmd_leads_export(args: argparse.Namespace) -> int:
    actor = _actor()

    def export(_svc: Any, ctx: Any) -> dict[str, Any]:
        from src.posture.leads import export as write_leads

        return write_leads(ctx, actor, args.file)

    return _run(args, "leads", export, lambda _d: True)


def _jobs() -> Any:
    from src.posture import jobs  # imported only when used

    return jobs


def _cmd_jobs_cancel(args: argparse.Namespace) -> int:
    actor = _actor()
    return _run(args, "job", lambda _svc, ctx: _jobs().cancel(ctx, args.job_id, actor), lambda _d: True)


def _scanning() -> Any:
    from src.posture import scanning  # imported only when a scan runs

    return scanning


def _cmd_scan(args: argparse.Namespace) -> int:
    actor = _actor()
    scanners = tuple(dict.fromkeys(args.scanner or ["trivy", "grype"]))
    layers = tuple(dict.fromkeys(args.layer or ["os_packages"]))

    def run(_svc: Any, ctx: Any) -> dict[str, Any]:
        acknowledged = _acknowledged(ctx, args, actor)
        return _scanning().scan(ctx, args.selector, actor, scanners, acknowledged, layers=layers)

    return _run(args, "scan", run, _all_scanned)


def _acknowledged(ctx: Any, args: argparse.Namespace, actor: str) -> frozenset[str]:
    """IR holds acknowledged by a signed grant (--hold-grant), or here (--ack-hold): with approver
    keys set only a signature counts. Without keys the ids are typed again at an interactive
    terminal: that stops slips and plain scripts, not a shell that fakes a terminal; the boundary is
    an approver key (and, in user mode, the account that owns posture.yaml)."""
    from src.posture.gated import grant_holds

    typed = frozenset(args.ack_hold)
    if typed:
        _confirm_holds_here(ctx, typed)
    held, _ = grant_holds(ctx, args.hold_grant, args.selector, actor)
    return typed | held


def _confirm_holds_here(ctx: Any, investigations: frozenset[str]) -> None:
    from src.posture.config.loader import load_posture_config
    from src.posture.errors import PostureError

    if load_posture_config(ctx.home).config.remediation.approver_keys:
        raise PostureError(
            "--ack-hold: with approver keys set, a person acknowledges IR holds by signing: "
            "`approvals request hold-ack`, `approvals sign`, `approvals confirm`, then --hold-grant: nothing contacted"
        )
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise PostureError("--ack-hold needs a person at an interactive terminal (or approver keys and "
                           "--hold-grant): nothing contacted")  # fmt: skip
    wanted = sorted(investigations)
    print(f"Contact hosts held for investigation {', '.join(wanted)}? Type the id(s) again to confirm: ",
          end="", file=sys.stderr, flush=True)  # fmt: skip
    if sorted(sys.stdin.readline().replace(",", " ").split()) != wanted:
        raise PostureError("confirmation did not match: nothing contacted")


def _all_scanned(data: dict[str, Any]) -> bool:
    """Exit 0 only when hosts were selected and every one was fully scanned (nothing refused)."""
    results = data["results"]
    return bool(results) and not data.get("refused") and all(r["status"] == "scanned" for r in results)


def _rematch() -> Any:
    from src.posture import rematch  # imported only when used

    return rematch


def _cmd_sbom_list(args: argparse.Namespace) -> int:
    return _run(args, "sbom_list", lambda _svc, ctx: _rematch().sbom_list(ctx), lambda data: not data["problems"])


def _all_rematched(data: dict[str, Any]) -> bool:
    """Nothing stored yet is not a failure (the daily timer runs before any scan); a named host
    without an inventory is (`not_found`), as is anything not fully re-matched."""
    return not data["problems"] and all(r["status"] == "rematched" for r in data["results"])


def _cmd_sbom_rematch(args: argparse.Namespace) -> int:
    actor = _actor()
    hosts = tuple(args.host)
    scanners = tuple(dict.fromkeys(args.scanner or ["trivy", "grype"]))
    return _run(args, "rematch", lambda _svc, ctx: _rematch().rematch(ctx, actor, hosts, scanners), _all_rematched)


def _data() -> Any:
    from src.posture.data import commands  # imported only when used

    return commands


def _cmd_data_status(args: argparse.Namespace) -> int:
    return _run(args, "data", lambda _svc, ctx: _data().data_status(ctx), lambda data: data["fresh"])


def _cmd_data_refresh(args: argparse.Namespace) -> int:
    refused = _administrator_only("data refresh")
    if refused is not None:
        return refused
    actor = _actor()
    only_feeds = tuple(dict.fromkeys(args.feed or ()))
    parts = ("feeds",) if only_feeds else (args.only,) if args.only else ("databases", "feeds")
    return _run(
        args, "data", lambda _svc, ctx: _data().data_refresh(ctx, actor, parts, only_feeds), lambda data: data["fresh"]
    )


def _register_token(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    token = commands.add_parser("token", help="Bearer tokens for the HTTP transport (administrators)")
    token.set_defaults(func=_print_help(token))
    sub = token.add_subparsers(dest="token_command", metavar="{create,revoke}")
    create = sub.add_parser(
        "create", parents=[output_parent], help="Issue a token (printed once; the ledger records who has it)"
    )
    create.add_argument("--subject", required=True, help="who the token is for (e.g. alice, soc-dashboard)")
    create.add_argument("--lifetime", default="8h", help="e.g. 30m, 8h, 1d (default 8h; capped by posture.yaml)")
    create.add_argument("--scope", action="append", default=[], help="scope (repeatable; default: the required ones)")
    create.set_defaults(func=_cmd_token_create)
    revoke = sub.add_parser("revoke", parents=[output_parent], help="Refuse a token from now on")
    revoke.add_argument("jti", help="the token id (`token create` printed it; an identity provider's `jti` claim)")
    revoke.add_argument("--expires-at", help="the token's expiry, for identity provider tokens (else kept for good)")
    revoke.set_defaults(func=_cmd_token_revoke)


def _tokens() -> Any:
    from src.posture import tokens  # imported only when a token command runs

    return tokens


def _cmd_token_create(args: argparse.Namespace) -> int:
    refused = _administrator_only("token create")
    if refused is not None:
        return refused
    actor = _actor()
    return _run(
        args,
        "token",
        lambda _svc, ctx: _tokens().token_create(ctx, args.subject, args.lifetime, tuple(args.scope), actor),
        lambda _data: True,
    )


def _cmd_token_revoke(args: argparse.Namespace) -> int:
    refused = _administrator_only("token revoke")
    if refused is not None:
        return refused
    actor = _actor()
    return _run(
        args,
        "token_revoke",
        lambda _svc, ctx: _tokens().token_revoke(ctx, args.jti, actor, args.expires_at),
        lambda _data: True,
    )


def _register_findings(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    findings = commands.add_parser("findings", help="Findings store: import scanner batches, query findings")
    findings.set_defaults(func=_print_help(findings))
    sub = findings.add_subparsers(dest="findings_command", metavar="{import,sync,list,show}")
    load = sub.add_parser(
        "import", parents=[output_parent], help="Import a scanner findings batch, a PingCastle or a Locksmith report"
    )
    load.add_argument("file", type=Path, help="findings batch (batch_version 1), PingCastle's ad_hc_<domain>.xml, "
                      "or Locksmith's ADCSIssues.CSV / ADCSRemediation.CSV")  # fmt: skip
    load.add_argument("--format", choices=["batch", "pingcastle", "locksmith"], default="batch",
                      help="batch (posture's JSON, default), pingcastle (a health-check XML you ran) or locksmith "
                      "(Invoke-Locksmith -Mode 2 or 3); the domain must be one the inventory names")  # fmt: skip
    load.add_argument("--domain", help="locksmith: the forest the CSV covers (every row must name it)")
    load.add_argument("--observed-at", help="locksmith: when it ran, with a zone (e.g. 2026-11-16T13:05:00Z); "
                      "the CSV holds no time, its file name has the date and a 12-hour time")  # fmt: skip
    load.add_argument("--complete", action="store_true",
                      help="locksmith: it was a full run (-Scans All), so Locksmith findings it no longer lists are "
                      "fixed; without it, nothing is retired")  # fmt: skip
    load.set_defaults(func=_cmd_findings_import)
    sync = sub.add_parser(
        "sync", parents=[output_parent], help="Send findings Elasticsearch does not have yet (retry after an import)"
    )
    sync.add_argument("--full", action="store_true", help="forget what was sent and re-send every finding")
    sync.set_defaults(func=_cmd_findings_sync)
    listing = sub.add_parser("list", parents=[output_parent], help="Query findings (default: active ones)")
    add_finding_filters(listing)
    listing.add_argument("--limit", type=int, default=50, help="page size (max 500)")
    listing.add_argument("--offset", type=int, default=0)
    listing.set_defaults(func=_cmd_findings_list)
    show = sub.add_parser("show", parents=[output_parent], help="One finding with its sources")
    show.add_argument("fingerprint", help="fingerprint or its first 8+ hex characters")
    show.set_defaults(func=_cmd_findings_show)


def _print_help(parser: argparse.ArgumentParser) -> Callable[[argparse.Namespace], int]:
    def show_help(_args: argparse.Namespace) -> int:
        parser.print_help()
        return EXIT_OK

    return show_help


def _run(
    args: argparse.Namespace, kind: str, action: Callable[[Any, Any], dict[str, Any]], ok: Callable[[dict], bool]
) -> int:
    try:
        from src.posture import service
        from src.posture.output import render
    except ImportError as exc:
        print(f"posture unavailable ({exc}): {EXTRA_HINT}", file=sys.stderr)
        return EXIT_USAGE
    try:
        from src.posture.exceptions import enforce_quietly

        enforce_quietly(service.ServiceContext.from_env())  # an exception that has ended hides nothing from here on
        data = action(service, service.ServiceContext.from_env())
    except service.PostureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        detail = getattr(exc, "detail", None)  # tool output for the operator; never sent to MCP clients
        if detail:
            print(detail, file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"Error: {exc.strerror or exc}{f' ({exc.filename})' if exc.filename else ''}", file=sys.stderr)
        return EXIT_USAGE
    print(render(kind, data, args.output))
    if not kind.startswith("webhook"):
        from src.posture.exceptions import enforce_quietly
        from src.posture.webhooks import deliver_quietly

        enforce_quietly(service.ServiceContext.from_env())  # expired exceptions reopen their findings
        deliver_quietly(service.ServiceContext.from_env())  # best effort: never changes the exit code
    return EXIT_OK if ok(data) else EXIT_NOT_READY


def _cmd_network_discover(args: argparse.Namespace) -> int:
    from src.posture.discovery import discover

    actor = _actor()
    return _run(args, "discover", lambda _svc, ctx: discover(ctx, actor), lambda data: not data["gaps"])


def _cmd_watch(args: argparse.Namespace) -> int:
    import os

    from src.posture.home import resolve_home
    from src.posture.server import posture_log_file
    from src.shared.watch import run

    return run(args.log or posture_log_file(resolve_home(), os.environ), "posture", last=max(args.last, 0))


def _cmd_doctor(args: argparse.Namespace) -> int:
    return _run(args, "doctor", lambda svc, ctx: svc.doctor(ctx), lambda data: data["ready"])


def _cmd_scope_show(args: argparse.Namespace) -> int:
    return _run(args, "scope", lambda svc, ctx: svc.scope_summary(ctx), lambda data: data["status"] == "active")


def _cmd_scope_import(args: argparse.Namespace) -> int:
    refused = _administrator_only("scope import")
    if refused is not None:
        return refused
    actor = _actor()
    return _run(args, "scope_import", lambda svc, ctx: svc.scope_import(ctx, args.file, actor), lambda _data: True)


def _cmd_inventory_resolve(args: argparse.Namespace) -> int:
    return _run(args, "resolve", lambda svc, ctx: svc.inventory_resolve(ctx, args.selector), lambda _data: True)


def _all_ok(data: dict[str, Any]) -> bool:
    return bool(data["results"]) and all(row["status"] == "ok" for row in data["results"])


def _cmd_check_access(args: argparse.Namespace) -> int:
    actor = _actor()
    action = lambda svc, ctx: svc.check_access(ctx, args.selector, actor, _acknowledged(ctx, args, actor))  # noqa: E731
    return _run(args, "check_access", action, _all_ok)


def _cmd_holds_list(args: argparse.Namespace) -> int:
    return _run(args, "holds", lambda svc, ctx: svc.holds_list(ctx), lambda _data: True)


def _cmd_tools_list(args: argparse.Namespace) -> int:
    return _run(args, "tools", lambda svc, ctx: svc.tools_status(ctx), lambda _data: True)


def _cmd_tools_verify(args: argparse.Namespace) -> int:
    def all_trusted(data: dict[str, Any]) -> bool:
        return all(tool["state"] not in {"tampered", "untrusted", "error"} for tool in data["tools"])

    return _run(args, "tools", lambda svc, ctx: svc.tools_status(ctx), all_trusted)


def _cmd_tools_install(args: argparse.Namespace) -> int:
    refused = _administrator_only("tools install")
    if refused is not None:
        return refused
    actor = _actor()
    return _run(
        args,
        "tools_install",
        lambda svc, ctx: svc.tools_install(ctx, tuple(args.tools), actor),
        lambda data: all(r["result"] in {"installed", "already_installed"} for r in data["results"]),
    )


def _cmd_findings_import(args: argparse.Namespace) -> int:
    refused = _administrator_only("findings import")
    if refused is not None:
        return refused
    actor = _actor()
    return _run(
        args,
        "findings_import",
        lambda svc, ctx: svc.findings_import(
            ctx,
            args.file,
            actor,
            args.format,
            domain=args.domain,
            complete=args.complete,
            observed_at=args.observed_at,
        ),
        lambda data: data["warning"] is None and data["store"]["status"] in {"disabled", "synced"},
    )


def _cmd_findings_sync(args: argparse.Namespace) -> int:
    refused = _administrator_only("findings sync")
    if refused is not None:
        return refused
    actor = _actor()
    return _run(
        args,
        "findings_sync",
        lambda svc, ctx: svc.findings_sync(ctx, actor, full=args.full),
        lambda d: d["status"] == "synced",
    )


def add_finding_filters(parser: argparse.ArgumentParser) -> None:
    """The flags that select findings, shared by `findings list` and `export`."""
    parser.add_argument("--host", action="append", default=[], help="host id or name (repeatable)")
    parser.add_argument("--layer", action="append", default=[], help="e.g. os_packages, config (repeatable)")
    states = parser.add_mutually_exclusive_group()
    states.add_argument("--state", action="append",
                        help="new, open, reopened, fixed, accepted, not_affected, false_positive (repeatable)")  # fmt: skip
    states.add_argument("--all-states", action="store_true", help="include fixed and excepted findings")
    parser.add_argument("--severity", action="append", default=[], help="critical, high, ... (repeatable)")
    parser.add_argument("--issue", help="CVE/advisory id or check id")
    parser.add_argument("--scanner", help="only findings this scanner reported")
    parser.add_argument("--package", help="package name")
    parser.add_argument("--conflict", action="store_true", help="only findings the scanners disagree on")
    parser.add_argument("--kev", action="store_true", help="only findings in CISA's KEV catalogue")
    parser.add_argument("--decision", action="append", default=[], metavar="LEVEL",
                        help="SSVC decision: track, track*, attend, act (repeatable)")  # fmt: skip
    parser.add_argument(
        "--due-within",
        type=int,
        metavar="DAYS",
        help="due date (risk.sla_policy: BOD 26-04, PCI DSS or custom) within DAYS (overdue included)",
    )


def finding_filters(svc: Any, args: argparse.Namespace, limit: int = 50, offset: int = 0) -> tuple[Any, Any]:
    """(Filters, RiskFilters) from the flags add_finding_filters adds."""
    from src.posture.enrich.views import risk_filters

    states = svc.ALL_STATES if args.all_states else (tuple(args.state) if args.state else None)
    filters = svc.make_filters(hosts=tuple(args.host), layers=tuple(args.layer), states=states,
                               severities=tuple(args.severity), issue=args.issue, scanner=args.scanner,
                               package=args.package, conflict_only=args.conflict, limit=limit, offset=offset)  # fmt: skip
    return filters, risk_filters(args.kev, tuple(args.decision), args.due_within)


def _cmd_findings_list(args: argparse.Namespace) -> int:
    def query(svc: Any, ctx: Any) -> dict[str, Any]:
        filters, wanted = finding_filters(svc, args, args.limit, args.offset)
        return svc.findings_query(ctx, filters, wanted)

    return _run(args, "findings", query, lambda _data: True)


def _cmd_findings_show(args: argparse.Namespace) -> int:
    return _run(args, "finding", lambda svc, ctx: svc.finding_with_fix(ctx, args.fingerprint), lambda _data: True)


def _with_bundle(settings: Any, args: argparse.Namespace) -> Any:
    """Settings that install from a signed offline bundle, verified here before any step runs:
    its wheels for the Python environment, its mirror/ as tool_store.local_mirror."""
    from dataclasses import replace

    from src.posture import bundle
    from src.posture.toolstore.store import controller_platform
    from src.version import __version__

    if args.bundle is None or args.bundle_pubkey is None or args.uninstall:
        raise bundle.BundleError("--bundle DIR and --bundle-pubkey FILE go together, and not with --uninstall")
    path = args.bundle.resolve()
    verified = bundle.verify(path, bundle.keys_from(args.bundle_pubkey, ()))
    if verified["posture_version"] != __version__:
        raise bundle.BundleError(f"this bundle is posture {verified['posture_version']}, this is {__version__}: "
                                 "install it with the bundle's setup.sh")  # fmt: skip
    here = (controller_platform(), f"{sys.version_info.major}.{sys.version_info.minor}")
    if (verified["platform"], verified["python"]) != here:
        raise bundle.BundleError(f"this bundle is for {verified['platform']} with Python {verified['python']}; "
                                 f"this controller is {here[0]} with Python {here[1]}: build one for it")  # fmt: skip
    override = (("tool_store", "local_mirror"), str(path / "mirror"))
    return replace(settings, bundle=path, config_overrides=(*settings.config_overrides, override))


def _quickstart_setup_args(answers_path: Path, output: str) -> argparse.Namespace:
    """A setup namespace for the quickstart apply: converge from the generated answers, nothing else."""
    return argparse.Namespace(
        answers=answers_path, bundle=None, bundle_pubkey=None, mode=None, check=False, diff=False, json=False,
        output=output, purge=False, uninstall=False, yes=False, lock_request=None, steps=None,
        skip_steps=frozenset(),
    )  # fmt: skip


def _cmd_quickstart(args: argparse.Namespace) -> int:
    refused = _administrator_only("quickstart")
    if refused is not None:
        return refused
    try:
        from src.posture import quickstart
    except ImportError as exc:
        print(f"posture unavailable ({exc}): {EXTRA_HINT}", file=sys.stderr)
        return EXIT_USAGE

    def ask(question: str, default: str) -> str:
        return input(f"{question} [{default}]: ").strip() or default if default else input(f"{question}: ").strip()

    def confirm(question: str, default: bool) -> bool:
        return quickstart._is_yes(input(f"{question} ({'Y/n' if default else 'y/N'}): "), default)

    def say(heading: str) -> None:
        print(f"\n{heading}", file=sys.stderr)

    answers = quickstart.prompt_answers(ask, confirm, say)
    scope_path, answers_path = quickstart.write_files(answers, args.out)
    print(f"\nWrote:\n  {scope_path}\n  {answers_path}", file=sys.stderr)
    print(
        f"\n----- scope.yaml -----\n{scope_path.read_text()}\n----- setup.answers.yaml -----\n{answers_path.read_text()}"
    )

    next_steps = (f"  crowdsentinel posture scope import {scope_path}\n"
                  f"  crowdsentinel posture setup --answers {answers_path}\n"
                  "  crowdsentinel posture doctor")  # fmt: skip
    if args.write_only:
        print(f"\nFiles written. When ready, run:\n{next_steps}", file=sys.stderr)
        return EXIT_OK
    if not args.yes and not confirm("\nApply now (import the scope and converge the controller)?", False):
        print(f"\nNot applied. When ready, run:\n{next_steps}", file=sys.stderr)
        return EXIT_OK

    print("\nImporting scope", file=sys.stderr)
    rc = _cmd_scope_import(argparse.Namespace(file=scope_path, output=args.output))
    if rc != EXIT_OK:
        return rc
    print("\nConverging the controller", file=sys.stderr)
    rc = _cmd_setup(_quickstart_setup_args(answers_path, args.output))
    if rc == 4:  # installed, but a manual action is outstanding (e.g. a posture.yaml.new to merge)
        print("\nNote: setup left a manual action (exit 4) — review the lines above.", file=sys.stderr)
    elif rc != EXIT_OK:
        return rc
    print("\nReadiness", file=sys.stderr)
    _cmd_doctor(argparse.Namespace(output=args.output))
    print("\nNext: put the scan account's PUBLIC key on your hosts, then `check-access` and `scan`.", file=sys.stderr)
    return EXIT_OK


def _cmd_setup(args: argparse.Namespace) -> int:
    refused = _administrator_only("setup")
    if refused is not None:
        return refused
    try:
        from src.posture.errors import PostureError
        from src.posture.output import render, setup_diffs
        from src.posture.setup import engine
        from src.posture.setup.answers import load_answers, resolve_settings
        from src.posture.setup.steps import catalogue
    except ImportError as exc:
        print(f"posture unavailable ({exc}): {EXTRA_HINT}", file=sys.stderr)
        return EXIT_USAGE
    actor = _actor()
    if args.purge and not (args.uninstall and args.yes):
        print("Error: --purge needs --uninstall and --yes (it deletes the posture home)", file=sys.stderr)
        return EXIT_USAGE
    try:
        from_stdin = args.answers == Path("-")
        content = sys.stdin.buffer.read(1024 * 1024 + 1) if from_stdin else None
        answers = load_answers(args.answers, content) if args.answers else None
        answers_dir = None if from_stdin or not args.answers else args.answers.resolve().parent
        settings = resolve_settings(answers, answers_dir=answers_dir, mode_flag=args.mode, purge=args.purge)
        if args.bundle is not None or args.bundle_pubkey is not None:
            settings = _with_bundle(settings, args)
        ctx = engine.SetupContext.create(
            settings, check=args.check, actor=actor, uninstall=args.uninstall, lock_request=args.lock_request
        )
        steps = catalogue(system=settings.mode == "system", uninstall=args.uninstall)
        report = engine.run_setup(ctx, steps, only=args.steps, skip=args.skip_steps, uninstall=args.uninstall)
    except engine.SetupBusyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return engine.EXIT_FAILED
    except PostureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"Error: {exc.strerror or exc}{f' ({exc.filename})' if exc.filename else ''}", file=sys.stderr)
        return engine.EXIT_FAILED
    fmt = "json" if args.json else args.output
    print(render("setup", report, fmt))
    if args.diff and fmt != "json":
        print(setup_diffs(report))
    return int(report["exit_code"])
