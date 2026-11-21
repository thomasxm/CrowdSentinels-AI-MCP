"""`crowdsentinel posture upstream list | vuln | scan`: the upstream gateway (src/posture/upstreams.py)
on the CLI, as MCP clients reach it (`<upstream>_<tool>`): only what posture.yaml `upstreams[].allow`
lists, with the same argument policy (ids checked, paths only under `upstreams/<name>/artefacts/`),
audited in the ledger. Output from the upstream is data from another service (`untrusted`)."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    upstream = commands.add_parser("upstream", help="Allowlisted tools of upstream servers (OSV-Scanner, ...)")
    upstream.set_defaults(func=_print_help(upstream))
    sub = upstream.add_subparsers(dest="upstream_command", metavar="{list,vuln,scan,scan-fs,content,fleet}")
    listing = sub.add_parser("list", parents=[output_parent], help="Configured upstreams and what each allows")
    listing.set_defaults(func=_cmd_list)
    vuln = sub.add_parser("vuln", parents=[output_parent], help="One vulnerability record (CVE, GHSA or OSV id)")
    vuln.add_argument("vuln_id")
    vuln.add_argument("--upstream", default="osv", help="the upstream's name in posture.yaml (default osv)")
    vuln.set_defaults(func=_cmd_vuln)
    scan = sub.add_parser("scan", parents=[output_parent], help="Vulnerable dependencies in staged artefacts")
    scan.add_argument("paths", nargs="+", help="paths under <home>/upstreams/<name>/artefacts/")
    scan.add_argument("--recursive", action="store_true")
    scan.add_argument("--upstream", default="osv")
    scan.set_defaults(func=_cmd_scan)
    scan_fs = sub.add_parser("scan-fs", parents=[output_parent], help="Trivy findings for staged artefacts (offline)")
    scan_fs.add_argument("target", help="a directory or file under <home>/upstreams/<name>/artefacts/")
    scan_fs.add_argument("--scanners", default="vuln", help="comma-separated: vuln, misconfig, secret, license")
    scan_fs.add_argument("--severity", default="", help="comma-separated: CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN")
    scan_fs.add_argument("--fixed-only", action="store_true", help="only vulnerabilities with a fixed version")
    scan_fs.add_argument("--upstream", default="trivy", help="the upstream's name in posture.yaml (default trivy)")
    scan_fs.set_defaults(func=_cmd_scan_fs)
    from src.posture.upstreams import CAC_TOOLS

    content = sub.add_parser("content", parents=[output_parent], help="ComplianceAsCode rule/profile/control lookups")
    content.add_argument("tool", choices=sorted(CAC_TOOLS), help="the lookup")
    for flag in ("product", "rule-id", "profile-id", "control-id", "query", "severity"):
        content.add_argument(f"--{flag}")
    content.add_argument("--limit", type=int)
    content.add_argument("--upstream", default="cac", help="the upstream's name in posture.yaml (default cac)")
    content.set_defaults(func=_cmd_content)
    from src.posture.upstreams import FLEET_TOOLS

    fleet = sub.add_parser("fleet", parents=[output_parent], help="Hosts, software, policies and CVEs from Fleet")
    fleet.add_argument("tool", choices=sorted(FLEET_TOOLS), help="the read-only Fleet tool")
    for flag in sorted({key.replace("_", "-") for spec in FLEET_TOOLS.values() for key in spec}):
        fleet.add_argument(f"--{flag}")
    fleet.add_argument("--upstream", default="fleet", help="the upstream's name in posture.yaml (default fleet)")
    fleet.set_defaults(func=_cmd_fleet)


def _cmd_list(args: argparse.Namespace) -> int:
    from src.posture import upstreams
    from src.posture.cli import _run

    return _run(args, "upstreams", lambda _svc, ctx: {"upstreams": upstreams.status(ctx)}, lambda _data: True)


def _cmd_vuln(args: argparse.Namespace) -> int:
    from src.posture import upstreams
    from src.posture.cli import _actor, _run

    actor = _actor()
    action = lambda _svc, ctx: upstreams.call(  # noqa: E731
        ctx, args.upstream, "get_vulnerability_details", {"vuln_id": upstreams.check_vuln_id(args.vuln_id)}, actor
    )
    return _run(args, "upstream_call", action, lambda data: not data["truncated"])


def _cmd_scan(args: argparse.Namespace) -> int:
    from src.posture import upstreams
    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        checked = {"paths": upstreams.check_paths(ctx, args.upstream, args.paths), "recursive": args.recursive,
                   "ignore_glob_patterns": []}  # fmt: skip
        return upstreams.call(ctx, args.upstream, "scan_vulnerable_dependencies", checked, actor)

    return _run(args, "upstream_call", action, lambda data: not data["truncated"])


def _cmd_scan_fs(args: argparse.Namespace) -> int:
    from src.posture import upstreams
    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        listed = lambda text: [part.strip() for part in text.split(",") if part.strip()] or None  # noqa: E731
        checked = upstreams.check_scan_filesystem(
            ctx, args.upstream, args.target, listed(args.scanners), listed(args.severity), args.fixed_only
        )
        return upstreams.call(ctx, args.upstream, "scan_filesystem", checked, actor)

    return _run(args, "upstream_call", action, lambda data: not data["truncated"])


def _cmd_content(args: argparse.Namespace) -> int:
    from src.posture import upstreams
    from src.posture.cli import _actor, _run

    actor = _actor()
    given = {
        key: getattr(args, key)
        for key in ("product", "rule_id", "profile_id", "control_id", "query", "severity", "limit")
    }

    def action(_svc: Any, _ctx: Any) -> dict[str, Any]:
        return upstreams.call(_ctx, args.upstream, args.tool, upstreams.check_cac(args.tool, given), actor)

    return _run(args, "upstream_call", action, lambda data: not data["truncated"])


def _cmd_fleet(args: argparse.Namespace) -> int:
    from src.posture import upstreams
    from src.posture.cli import _actor, _run

    actor = _actor()
    keys = {key for spec in upstreams.FLEET_TOOLS.values() for key in spec}
    given = {key: getattr(args, key) for key in keys}

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        return upstreams.call(ctx, args.upstream, args.tool, upstreams.check_fleet(args.tool, given), actor)

    return _run(args, "upstream_call", action, lambda data: not data["truncated"])
