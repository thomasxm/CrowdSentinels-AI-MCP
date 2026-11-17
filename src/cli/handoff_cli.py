"""`crowdsentinel handoff candidates | export | import-report`: the IR side of the IR <-> posture
bridge (src/storage/posture_bridge.py). MCP: posture_handoff_candidates, export_posture_handoff,
import_posture_report."""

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
    sub = parser.add_subparsers(dest="handoff_command", metavar="{candidates,export,import-report}")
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
