#!/usr/bin/env bash
# final_acceptance_test.sh — the single command to certify the endpoint-forensics
# feature set (all phases) before release: new features work, old tools still work,
# 100% coverage on the critical mapping/feature modules, and every emitted MITRE
# ATT&CK technique/tactic validated against the authoritative attack.mitre.org data.
#
# Usage:
#   ./scripts/final_acceptance_test.sh            # offline gates (A-D)
#   REFRESH_ATTACK=1 ./scripts/final_acceptance_test.sh   # also re-pull the ATT&CK catalog
#   LIVE=1 ./scripts/final_acceptance_test.sh      # also run live range smoke (needs tunnel)
#
# Exit non-zero on the first failing gate. See
# docs/plans/2026-06-11-final-acceptance-test.md for the full procedure + rationale.
set -uo pipefail
cd "$(dirname "$0")/.." || { echo "cannot cd to repo root" >&2; exit 1; }
fail() { echo "FINAL-TEST FAILED at: $*" >&2; exit 1; }
hr() { printf '\n========== %s ==========\n' "$*"; }

# Modules required to hold 100% line+branch coverage. GROW this list as each phase
# lands its feature module (Phase 1 extractor paths, Phase 5 osquery client, etc.).
CRITICAL_100=(
  "src/clients/common/attack_mapping.py"
)

# ---- Gate A: full unit + integration suite (regression: old + new) -------------
hr "A. Full test suite (excludes live ES integration)"
uv run python -m pytest tests/ -q \
  --ignore=tests/test_live_elasticsearch_integration.py \
  || fail "unit/integration suite"

# ---- Gate B: 100% coverage on the critical mapping/feature modules --------------
hr "B. 100% coverage on critical modules"
cov_args=()
for m in "${CRITICAL_100[@]}"; do cov_args+=("--cov=${m%.py}"); done
uv run python -m pytest tests/test_attack_mapping.py tests/test_attack_mapping_authoritative.py -q \
  "${cov_args[@]}" --cov-report=term-missing --cov-fail-under=100 \
  || fail "100% coverage on ${CRITICAL_100[*]}"

# ---- Gate C: authoritative MITRE ATT&CK validation -----------------------------
hr "C. Authoritative ATT&CK validation (every technique/tactic vs attack.mitre.org)"
if [ "${REFRESH_ATTACK:-0}" = "1" ]; then
  uv run python scripts/refresh_attack_catalog.py || fail "ATT&CK catalog refresh"
fi
uv run python -m pytest tests/test_attack_mapping_authoritative.py -q -rs \
  || fail "ATT&CK authoritative validation"

# ---- Gate D: connector / tool inventory regression -----------------------------
hr "D. Connector + tool inventory regression (old features intact)"
uv run python -m pytest tests/test_connector_status.py tests/test_cross_tool_ioc_sharing.py \
  tests/test_investigation_state.py tests/test_mcp_investigation_tools.py -q \
  || fail "connector/tool inventory regression"

# ---- Gate E (optional): live range smoke, CLAUDE.md 6-stage -------------------
if [ "${LIVE:-0}" = "1" ]; then
  hr "E. Live range smoke (requires ES tunnel on \$ELASTICSEARCH_HOSTS)"
  : "${WIN_INDEX:=winlogbeat-*}"
  uv run crowdsentinel health -o json >/dev/null || fail "live: health"
  uv run crowdsentinel hunt "event.code:4688" -i "$WIN_INDEX" -o json \
    | uv run crowdsentinel analyse -c "final-test priv/exec" -o json >/dev/null \
    || fail "live: hunt|analyse json"
  uv run crowdsentinel hunt "event.code:4688" -i "$WIN_INDEX" -o table >/dev/null || fail "live: hunt table"
  uv run crowdsentinel hunt "event.code:4688" -i "$WIN_INDEX" -o summary >/dev/null || fail "live: hunt summary"
  uv run python /tmp/p0_verify.py "$WIN_INDEX" || fail "live: investigation-store Gap 1/3 verification"
  echo "Live smoke OK."
else
  echo "(Gate E live smoke skipped — set LIVE=1 with an ES tunnel up.)"
fi

hr "ALL GATES PASSED"
