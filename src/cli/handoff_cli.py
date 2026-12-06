"""`crowdsentinel handoff candidates | export | import-report | activity | context | hold | release |
holds`: the IR side of the IR <-> posture bridge (src/storage/posture_bridge.py,
src/storage/posture_activity.py, src/storage/ir_holds.py). MCP: posture_handoff_candidates,
export_posture_handoff, import_posture_report, posture_activity_check, posture_context,
place_ir_hold, release_ir_hold, list_ir_holds (tests/test_ir_posture_parity.py)."""

from __future__ import annotations

import argparse
import getpass
import json
import socket
import sys
from pathlib import Path
from typing import Any


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser("handoff", help="Ask the posture toolset about hosts in an investigation")
    sub = parser.add_subparsers(
        dest="handoff_command", metavar="{candidates,export,import-report,activity,context,hold,release,holds}"
    )
    candidates = sub.add_parser("candidates", help="The investigation's hostname IoCs (hosts you might hand over)")
    candidates.add_argument("--investigation", default=None)
    candidates.set_defaults(func=_cmd_candidates)
    export = sub.add_parser("export", help="Write a handoff for posture (0600, noted in the investigation)")
    export.add_argument("--investigation", default=None)
    export.add_argument("--host", action="append", default=[], metavar="NAME[=REASON]",
                        help="a host name, FQDN or address, optionally =why (repeatable)")  # fmt: skip
    export.add_argument("--cve", action="append", default=[])
    export.add_argument("--technique", action="append", default=[])
    export.add_argument("--package", action="append", default=[])
    export.set_defaults(func=_cmd_export)
    report = sub.add_parser("import-report", help="Read posture's handoff report into its investigation")
    report.add_argument("file", type=Path)
    report.set_defaults(func=_cmd_import)
    activity = sub.add_parser("activity", help="Was the posture toolset working on a host at a time (its runs and "
                                               "network scans there)?")  # fmt: skip
    activity.add_argument("--host", required=True, help="a host name, FQDN or address")
    activity.add_argument("--start", required=True, help="ISO 8601, for example 2026-11-17T20:12:30Z")
    activity.add_argument("--end", default=None, help="ISO 8601 (default: the start)")
    activity.set_defaults(func=_cmd_activity)
    context = sub.add_parser("context", help="What posture's findings say about a host (context, not evidence)")
    context.add_argument("--host", required=True, help="a host name or FQDN")
    context.set_defaults(func=_cmd_context)
    hold = sub.add_parser("hold", help="Hold a host under investigation: posture changes nothing there until released")
    hold.add_argument("--investigation", required=True)
    hold.add_argument("--host", action="append", required=True, metavar="NAME|FQDN|ADDRESS",
                      help="the host as the organisation knows it (repeat for its other names or addresses)")  # fmt: skip
    hold.add_argument("--reason", default="")
    hold.set_defaults(func=_cmd_hold)
    release = sub.add_parser("release", help="Release a hold once the host's evidence is collected")
    release.add_argument("--investigation", required=True)
    release.add_argument("--host", action="append", required=True, metavar="NAME|FQDN|ADDRESS")
    collected = release.add_mutually_exclusive_group(required=True)
    collected.add_argument("--evidence-collected", dest="evidence_collected", action="store_true")
    collected.add_argument("--no-evidence", dest="evidence_collected", action="store_false",
                           help="released without collecting evidence (cleared, or nothing to collect)")  # fmt: skip
    release.set_defaults(func=_cmd_release)
    holds = sub.add_parser("holds", help="The hosts IR holds (active ones unless --all)")
    holds.add_argument("--investigation", default=None)
    holds.add_argument("--all", action="store_true", help="released holds too")
    holds.set_defaults(func=_cmd_holds)
    parser.set_defaults(func=lambda _a: (parser.print_help(), 0)[1])


def _host(text: str) -> dict[str, Any]:
    import ipaddress

    value, _, reason = text.partition("=")
    try:
        ipaddress.ip_address(value)
        return {"addresses": [value], "reason": reason}
    except ValueError:
        return {"fqdn" if "." in value else "name": value, "reason": reason}


def _emit(result: dict[str, Any]) -> int:
    print(json.dumps(result, indent=2))
    return 2 if "error" in result else 0


def _cmd_candidates(args: argparse.Namespace) -> int:
    from src.storage.auto_capture import get_client
    from src.storage.posture_bridge import BridgeError, candidate_hosts

    try:
        return _emit({"hosts": candidate_hosts(get_client(), args.investigation)})
    except BridgeError as exc:
        return _emit({"error": str(exc)})


def _cmd_export(args: argparse.Namespace) -> int:
    from src.storage.auto_capture import get_client
    from src.storage.posture_bridge import BridgeError, export_handoff

    client = get_client()
    try:
        return _emit(export_handoff(client, [_host(h) for h in args.host], investigation_id=args.investigation,
                                    cves=args.cve, techniques=args.technique, packages=args.package,
                                    created_by=f"{getpass.getuser()}@{socket.gethostname()}",
                                    out_dir=Path(client.config.base_path) / "handoffs"))  # fmt: skip
    except BridgeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_import(args: argparse.Namespace) -> int:
    from src.storage.auto_capture import get_client
    from src.storage.posture_bridge import BridgeError, import_report

    client = get_client()
    try:
        return _emit(import_report(client, args.file, Path(client.config.base_path) / "handoffs"))
    except (BridgeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _search_client() -> Any:
    """The IR CLI's Elasticsearch client (the same settings as `crowdsentinel hunt`)."""
    from src.cli.main import _create_client

    return _create_client()


def _cmd_activity(args: argparse.Namespace) -> int:
    from src.storage import posture_activity

    problem = posture_activity.activity_problem(args.host, args.start, args.end)  # before connecting
    if problem:
        return _emit({"error": problem})
    return _emit(posture_activity.activity(args.host, args.start, args.end, _search_client()))


def _identifiers(hosts: list[str]) -> list[dict[str, Any]]:
    """--host values as held hosts: a hold names one short name and one FQDN, so each further name
    gets its own hold, every one carrying all the addresses (2026-12-06 review: a repeated --host
    kept only the last name, and posture could then miss the held host by another one)."""
    import ipaddress

    names, fqdns, addresses = [], [], []
    for value in hosts:
        try:
            ipaddress.ip_address(value)
            addresses.append(value)
        except ValueError:
            (fqdns if "." in value else names).append(value)
    count = max(len(names), len(fqdns), 1)
    return [{"name": names[i] if i < len(names) else None, "fqdn": fqdns[i] if i < len(fqdns) else None,
             "addresses": addresses} for i in range(count)]  # fmt: skip


def _cmd_hold(args: argparse.Namespace) -> int:
    from src.storage import ir_holds

    results = [ir_holds.place(args.investigation, reason=args.reason, **host) for host in _identifiers(args.host)]
    if len(results) == 1:
        return _emit(results[0])
    failed = [r["error"] for r in results if r.get("error")]
    combined: dict[str, Any] = {"placed": sum(bool(r.get("placed")) for r in results), "results": results}
    return _emit({**combined, "error": "; ".join(failed)} if failed else combined)


def _cmd_release(args: argparse.Namespace) -> int:
    from src.storage import ir_holds

    results = [ir_holds.release(args.investigation, args.evidence_collected, **host)
               for host in _identifiers(args.host)]  # fmt: skip
    released = sum(r.get("released", 0) for r in results)
    if released:  # a later set finds the holds an earlier one released: not an error
        return _emit({"released": released, "holds": [h for r in results for h in r.get("holds", [])]})
    return _emit(results[0])


def _cmd_holds(args: argparse.Namespace) -> int:
    from src.storage import ir_holds

    return _emit(ir_holds.list_holds(active_only=not args.all, investigation_id=args.investigation))


def _cmd_context(args: argparse.Namespace) -> int:
    from src.storage import posture_activity

    if not args.host.strip():  # before connecting
        return _emit({"error": "host: give a host name"})
    return _emit(posture_activity.context(args.host, _search_client()))
