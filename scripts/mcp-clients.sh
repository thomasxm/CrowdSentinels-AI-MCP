#!/usr/bin/env bash
# Add or remove the CrowdSentinel (IR) and Posture MCP servers in Codex CLI and/or Continue CLI.
#
#   ./scripts/mcp-clients.sh add    codex|continue|both
#   ./scripts/mcp-clients.sh remove codex|continue|both
#
# The IR server is added when ELASTICSEARCH_HOSTS is set (with ELASTICSEARCH_API_KEY, or
# ELASTICSEARCH_USERNAME and ELASTICSEARCH_PASSWORD): the variables the server itself reads.
# Run ./setup.sh first: this uses the servers and the Python environment it installs.
set -euo pipefail

CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="$CHECKOUT/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
    echo "error: $PYTHON not found: run ./setup.sh first" >&2
    exit 1
fi
exec "$PYTHON" -I "$CHECKOUT/scripts/mcp_clients.py" "$@"
