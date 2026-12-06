#!/usr/bin/env bash
# posture-mcp.sh — see every posture MCP tool call live, or start the posture MCP server.
# Assumes `crowdsentinel posture quickstart` (or `setup`) has run once: that registers the server
# with Claude Code, which then starts it itself (stdio). Every posture MCP server on this machine
# writes its tool calls to one log, so the default mode just shows that log live.
#
#   ./scripts/posture-mcp.sh                 # watch: every posture tool call on this machine, live
#   ./scripts/posture-mcp.sh http [PORT]     # start a streamable-http server (default 127.0.0.1:8002)
#   ./scripts/posture-mcp.sh stdio           # start a stdio server (an MCP client drives it)
#   POSTURE_MCP_HOST=0.0.0.0 ./scripts/posture-mcp.sh http    # bind elsewhere (with TLS!)
#   POSTURE_MCP_WATCH_LAST=50 ./scripts/posture-mcp.sh        # show the last 50 calls first (default 20)
#   NO_COLOR=1 ./scripts/posture-mcp.sh                       # watch without colour (piped output never has it)
set -uo pipefail

MODE="${1:-watch}"
PORT="${2:-8002}"
HOST="${POSTURE_MCP_HOST:-127.0.0.1}"
POSTURE_HOME="${CROWDSENTINEL_POSTURE_HOME:-${HOME}/.crowdsentinel/posture}"
LOG="${POSTURE_HOME}/logs/mcp-server.log"

log() { printf '[posture-mcp] %s\n' "$*" >&2; }
die() { log "FATAL: $*"; exit 1; }

# Tool-call lines in colour on a terminal: the time dim, each call (>>>) cyan, each answer (<<<) green
# when ok and red on an error, the tool name bold. Unchanged when piped or with NO_COLOR set.
paint() {
  if [ ! -t 1 ] || [ -n "${NO_COLOR:-}" ]; then
    cat
    return
  fi
  local off=$'\e[0m' bold=$'\e[1m' dim=$'\e[2m' red=$'\e[31m' green=$'\e[32m' cyan=$'\e[36m'
  sed -u -E \
    -e "s/^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8})/${dim}\1${off}/" \
    -e "s/>>> tool=([A-Za-z0-9_]+)/${cyan}>>>${off} tool=${bold}\1${off}/" \
    -e "s/<<< tool=([A-Za-z0-9_]+) status=ok/${green}<<<${off} tool=${bold}\1${off} ${green}status=ok${off}/" \
    -e "s/<<< tool=([A-Za-z0-9_]+) status=error(.*)$/${red}<<<${off} tool=${bold}\1${off} ${red}status=error\2${off}/"
}

# The server from the install the `crowdsentinel` command runs from (the same code as the CLI and
# the server Claude Code starts); then one on PATH; PyPI only as the last resort.
resolve_server() {
  local cli py
  cli="$(command -v crowdsentinel 2>/dev/null)" || cli=""
  if [ -n "${cli}" ]; then
    py="$(head -1 "${cli}" | sed -n 's/^#!\(\/[^ ]*\).*/\1/p')"
    if [ -n "${py}" ] && [ -x "$(dirname "${py}")/crowdsentinel-posture-mcp-server" ]; then
      SRV=("$(dirname "${py}")/crowdsentinel-posture-mcp-server"); return
    fi
  fi
  if command -v crowdsentinel-posture-mcp-server >/dev/null; then SRV=(crowdsentinel-posture-mcp-server); return; fi
  command -v uvx >/dev/null || die "no posture MCP server installed and no uvx: install 'crowdsentinel-mcp-server[posture]'"
  log "WARNING: no local posture install found; using the PyPI release, which may lack the newest features"
  SRV=(uvx --from 'crowdsentinel-mcp-server[posture]' crowdsentinel-posture-mcp-server)
}

case "${MODE}" in
  watch)
    [ -f "${LOG}" ] || die "no posture MCP server has run yet (${LOG} is missing): ask Claude something about posture, or run '$0 http'"
    log "every posture MCP tool call on this machine (Claude Code starts its own server); Ctrl+C stops watching"
    log "log: ${LOG}"
    grep ' tool=' "${LOG}" | tail -n "${POSTURE_MCP_WATCH_LAST:-20}" | paint
    tail -F -n 0 "${LOG}" 2>/dev/null | grep --line-buffered ' tool=' | paint
    ;;
  http|streamable-http)
    resolve_server
    # HTTP needs a 3072-bit RSA signing key under <home>/secrets/ (setup makes it); make it on first run.
    SEC="${POSTURE_HOME}/secrets"
    if [ ! -f "${SEC}/service-signing.pub" ]; then
      (umask 077 && mkdir -p "${SEC}")
      if [ -f "${SEC}/service-signing.key" ]; then
        # never replace an existing signing key: every token issued with it would stop working
        log "public key missing — deriving it from the existing signing key"
      else
        log "signing key missing — generating one (RSA 3072, PKCS8) under ${SEC}"
        (umask 077 && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "${SEC}/service-signing.key" 2>/dev/null) \
          || die "openssl genpkey failed; install openssl or run 'crowdsentinel posture setup'"
      fi
      openssl pkey -in "${SEC}/service-signing.key" -pubout -out "${SEC}/service-signing.pub" 2>/dev/null \
        || die "openssl pkey -pubout failed"
      chmod 600 "${SEC}/service-signing.key" "${SEC}/service-signing.pub"
      log "signing key ready"
    fi
    log "server: ${SRV[*]}"
    log "starting on http://${HOST}:${PORT}/mcp/ — Ctrl+C to stop. HTTP clients need a bearer token: crowdsentinel posture token create --help"
    exec "${SRV[@]}" --transport streamable-http --host "${HOST}" --port "${PORT}"
    ;;
  stdio)
    resolve_server
    log "server: ${SRV[*]} (stdio: an MCP client should be driving this process)"
    exec "${SRV[@]}" --transport stdio
    ;;
  -h|--help)
    awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
    ;;
  *)
    die "unknown mode '${MODE}': use watch (default), http [PORT] or stdio"
    ;;
esac
