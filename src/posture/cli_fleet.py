"""`crowdsentinel posture scanners | host-summary | exposure | vuln | kibana-objects`: read-only
views over what posture knows (src/posture/fleet.py), and Kibana saved objects
(src/posture/kibana.py). MCP: posture_scanners, posture_host_summary, posture_exposure,
posture_vuln_lookup, posture_kibana_objects."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    scanners = commands.add_parser("scanners", parents=[output_parent],
                                   help="Which scanner each layer and platform uses, and its installed version")  # fmt: skip
    scanners.set_defaults(func=_cmd_scanners)
    summary = commands.add_parser("host-summary", parents=[output_parent],
                                  help="One host: findings by layer, top actions, integrity leads, last scans")  # fmt: skip
    summary.add_argument("host")
    summary.set_defaults(func=_cmd_host_summary)
    exposure = commands.add_parser("exposure", parents=[output_parent],
                                   help="Every host a CVE, check or package affects (the blast radius)")  # fmt: skip
    which = exposure.add_mutually_exclusive_group(required=True)
    which.add_argument("--issue", help="a CVE or advisory id, or a check id")
    which.add_argument("--package", help="a package name")
    exposure.set_defaults(func=_cmd_exposure)
    vuln = commands.add_parser("vuln", parents=[output_parent],
                               help="One CVE from posture's data: KEV, EPSS, SSVC points, where it is in the fleet")  # fmt: skip
    vuln.add_argument("cve")
    vuln.set_defaults(func=_cmd_vuln)
    kibana = commands.add_parser("kibana-objects", parents=[output_parent],
                                 help="Kibana saved objects (data views, searches, a dashboard) to import")  # fmt: skip
    kibana.add_argument("--file", type=Path, help="write the NDJSON here (default: <home>/exports/)")
    kibana.set_defaults(func=_cmd_kibana)


def _view(args: argparse.Namespace, kind: str, action: Any) -> int:
    from src.posture.cli import _run

    return _run(args, kind, lambda _svc, ctx: action(ctx), lambda _d: True)


def _cmd_scanners(args: argparse.Namespace) -> int:
    from src.posture import fleet

    return _view(args, "scanners", fleet.scanners)


def _cmd_host_summary(args: argparse.Namespace) -> int:
    from src.posture import fleet

    return _view(args, "host_summary", lambda ctx: fleet.host_summary(ctx, args.host))


def _cmd_exposure(args: argparse.Namespace) -> int:
    from src.posture import fleet

    return _view(args, "exposure", lambda ctx: fleet.exposure(ctx, issue=args.issue, package=args.package))


def _cmd_vuln(args: argparse.Namespace) -> int:
    from src.posture import fleet

    return _view(args, "vuln", lambda ctx: fleet.vuln_lookup(ctx, args.cve))


def _cmd_kibana(args: argparse.Namespace) -> int:
    from src.posture import kibana

    return _view(args, "kibana_objects", lambda ctx: kibana.write(ctx, args.file))
