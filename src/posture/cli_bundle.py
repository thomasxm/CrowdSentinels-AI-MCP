"""`crowdsentinel posture bundle build | sign | verify`: signed offline bundles (src/posture/bundle.py)
on the CLI. MCP clients build and verify under <posture home>/bundles (`posture_bundle_build`,
`posture_bundle_verify`); signing is a person's step with the organisation's key, as approving is."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    bundle = commands.add_parser("bundle", help="Signed offline bundles for controllers with no internet")
    bundle.set_defaults(func=_print_help(bundle))
    sub = bundle.add_subparsers(dest="bundle_command", metavar="{build,sign,verify}")
    build = sub.add_parser("build", parents=[output_parent],
                           help="Fetch and check everything posture installs into an unsigned bundle")  # fmt: skip
    build.add_argument("--dir", type=Path, required=True, help="where to build it: an empty or new directory")
    build.add_argument("--platform", choices=["linux-x86_64", "linux-aarch64"], default="linux-x86_64")
    build.add_argument("--python", default="3.13", help="the offline controller's Python (wheels are for it)")
    build.add_argument("--no-data", dest="data", action="store_false",
                       help="leave out the vulnerability databases and feeds (about 1 GB compressed)")  # fmt: skip
    build.add_argument("--no-ee", dest="ee", action="store_false",
                       help="leave out the execution-environment image (built here with podman or docker)")  # fmt: skip
    build.add_argument("--feed", action="append", choices=["msrc", "vuxml"], default=[],
                       help="(repeatable) also this opt-in feed: msrc for Windows, vuxml for FreeBSD")  # fmt: skip
    build.set_defaults(func=_cmd_build)
    sign = sub.add_parser("sign", parents=[output_parent], help="Sign a bundle's manifest with your SSH key")
    sign.add_argument("bundle", type=Path)
    sign.add_argument("--key", type=Path, required=True, help="your private key (or its .pub with ssh-agent)")
    sign.set_defaults(func=_cmd_sign)
    verify = sub.add_parser("verify", parents=[output_parent],
                            help="Check the signature and every file before anything is used")  # fmt: skip
    verify.add_argument("bundle", type=Path)
    verify.add_argument("--pubkey", type=Path, help="the signer's public key (default: posture.yaml's approver keys)")
    verify.set_defaults(func=_cmd_verify)


def _cmd_build(args: argparse.Namespace) -> int:
    from src.posture import bundle
    from src.posture.cli import _run

    return _run(args, "bundle_build", lambda _svc, ctx: bundle.build(ctx, args.dir, args.platform, args.python, data=args.data,
                                                                feeds=tuple(args.feed), ee=args.ee),
                lambda _data: True)  # fmt: skip


def _cmd_sign(args: argparse.Namespace) -> int:
    from src.posture import bundle
    from src.posture.cli import _run

    return _run(args, "bundle_sign", lambda _svc, _ctx: bundle.sign(args.bundle, args.key), lambda _data: True)


def _cmd_verify(args: argparse.Namespace) -> int:
    from src.posture import bundle
    from src.posture.cli import _run

    return _run(args, "bundle_verify", lambda _svc, ctx: bundle.verify_with_approvers(ctx, args.bundle, args.pubkey),
                lambda data: data["verified"])  # fmt: skip
