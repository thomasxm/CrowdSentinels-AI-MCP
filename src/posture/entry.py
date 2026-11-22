"""`crowdsentinel-posture-mcp-server`: the posture MCP server's entry point. It imports only the
standard library first, so an install without the posture extra gets a plain message (as the CLI
gives) instead of a traceback."""

from __future__ import annotations

import sys

EXIT_UNAVAILABLE = 2


def main() -> int | None:
    try:
        from src.posture.server import main as server_main
    except ImportError as exc:
        from src.posture.cli import EXTRA_HINT

        print(f"posture unavailable ({exc}): {EXTRA_HINT}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    server_main()
    return None


if __name__ == "__main__":
    sys.exit(main())
