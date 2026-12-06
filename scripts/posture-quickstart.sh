#!/usr/bin/env bash
# posture-quickstart.sh — one-command: install the extra, run the guided wizard,
# sanity-check with `posture doctor`, then start the posture MCP server.
#
#   ./scripts/posture-quickstart.sh                 # streamable-http on 127.0.0.1:8002 (default)
#   ./scripts/posture-quickstart.sh stdio           # stdio transport (for an MCP client that spawns us)
#   ./scripts/posture-quickstart.sh http 9099       # streamable-http on 127.0.0.1:9099
#   NONINTERACTIVE=1 ./scripts/posture-quickstart.sh    # skip the wizard questions (use defaults)
#   SKIP_WIZARD=1    ./scripts/posture-quickstart.sh    # assume `posture quickstart` has already run
#   SKIP_EXTRA=1     ./scripts/posture-quickstart.sh    # don't attempt the pip-install of the posture extra
#   NO_DOCTOR=1      ./scripts/posture-quickstart.sh    # don't run `posture doctor` on start
#
# Prereqs: python 3.11+ and uv or pip in $PATH. On a fresh box this script will
# pip install 'crowdsentinel-mcp-server[posture]' into the current python env
# (set SKIP_EXTRA=1 to opt out — useful if you ran `./setup.sh --with posture`
# already or you installed from the source tree).
set -uo pipefail

TRANSPORT="${1:-http}"
PORT="${2:-8002}"
HOST="${POSTURE_MCP_HOST:-127.0.0.1}"

log() { printf '[posture-quickstart] %s\n' "$*" >&2; }
die() { log "FATAL: $*"; exit 1; }

# --- prereqs -----------------------------------------------------------------
command -v crowdsentinel >/dev/null \
  || command -v uvx >/dev/null \
  || die "neither 'crowdsentinel' nor 'uvx' is in PATH; install the package first (pip install 'crowdsentinel-mcp-server[posture]')"

CS() {
  # Use 'crowdsentinel' if it's on the PATH; otherwise fall back to 'uvx crowdsentinel-mcp-server'.
  if command -v crowdsentinel >/dev/null; then
    crowdsentinel "$@"
  else
    uvx --from crowdsentinel-mcp-server crowdsentinel "$@"
  fi
}

CS_POSTURE_SERVER() {
  if command -v crowdsentinel-posture-mcp-server >/dev/null; then
    crowdsentinel-posture-mcp-server "$@"
  else
    uvx --from crowdsentinel-mcp-server crowdsentinel-posture-mcp-server "$@"
  fi
}

# --- the posture extra -------------------------------------------------------
if [ -z "${SKIP_EXTRA:-}" ]; then
  if ! python -c 'import ansible, ansible_runner' >/dev/null 2>&1; then
    log "installing the 'posture' extra …"
    if command -v pip >/dev/null; then
      pip install --upgrade 'crowdsentinel-mcp-server[posture]' >/dev/null \
        || log "pip install failed — continuing in case the extra is already present via another route"
    else
      log "pip not in PATH; skipping the extra install (SKIP_EXTRA=1 to silence)"
    fi
  fi
fi

# --- quickstart wizard -------------------------------------------------------
if [ -z "${SKIP_WIZARD:-}" ]; then
  if [ -n "${NONINTERACTIVE:-}" ]; then
    log "running 'posture quickstart' non-interactively …"
    CS posture quickstart --yes >/dev/null || die "posture quickstart failed (check the wizard output above)"
  else
    log "running 'posture quickstart' — answer the short series of questions, then this script continues"
    CS posture quickstart || die "posture quickstart failed"
  fi
else
  log "SKIP_WIZARD set — assuming posture.yaml + scope.yaml are already in place"
fi

# --- doctor sanity-check -----------------------------------------------------
if [ -z "${NO_DOCTOR:-}" ]; then
  log "posture doctor — one-shot readiness check (set NO_DOCTOR=1 to skip)"
  if ! CS posture doctor -o summary; then
    log "posture doctor reported problems — fix them before starting the server (or set NO_DOCTOR=1 to continue anyway)"
    exit 2
  fi
fi

# --- start the server --------------------------------------------------------
cleanup() {
  if [ -n "${SERVER_PID:-}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    log "stopping posture MCP server (pid ${SERVER_PID})"
    kill -INT "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

case "${TRANSPORT}" in
  http|streamable-http)
    log "starting crowdsentinel-posture-mcp-server on http://${HOST}:${PORT}/mcp/"
    log "add it to your MCP client with: ./scripts/mcp-clients.sh add codex  (or 'continue', or 'both')"
    CS_POSTURE_SERVER --transport streamable-http --host "${HOST}" --port "${PORT}" &
    SERVER_PID=$!
    wait "${SERVER_PID}"
    ;;
  stdio)
    log "starting crowdsentinel-posture-mcp-server on stdio (an MCP client should be driving this process)"
    exec CS_POSTURE_SERVER --transport stdio
    ;;
  *)
    die "unknown transport '${TRANSPORT}' — use 'http' (default) or 'stdio'"
    ;;
esac
