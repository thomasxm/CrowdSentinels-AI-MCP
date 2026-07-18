#!/usr/bin/env bash
# CrowdSentinel full test suite — bottom-up pyramid, self-sufficient.
#
#   ./scripts/run_test_suite.sh              # unit+coverage, integration, api, e2e
#   ./scripts/run_test_suite.sh --with-system # also run tests/system (BYO ES + internet)
#   CS_TEST_ES_URL=http://localhost:9200 ./scripts/run_test_suite.sh  # reuse own ES
#
# Elasticsearch is provisioned automatically via testcontainers unless
# CS_TEST_ES_URL points at an existing cluster. Coverage policy (fail_under)
# lives in pyproject.toml [tool.coverage.report].

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

WITH_SYSTEM=0
[ "${1:-}" = "--with-system" ] && WITH_SYSTEM=1

declare -a NAMES RESULTS
overall=0

run_stage() {
    local name="$1"; shift
    echo ""
    echo "=================================================================="
    echo "  STAGE: ${name}"
    echo "  CMD:   $*"
    echo "=================================================================="
    if "$@"; then
        NAMES+=("$name"); RESULTS+=("PASS")
    else
        NAMES+=("$name"); RESULTS+=("FAIL"); overall=1
    fi
}

# -- Stage 1: unit tests with the coverage policy gate ----------------------
run_stage "unit + coverage gate" \
    uv run python -m pytest tests/ -q --tb=short \
        --ignore=tests/test_live_elasticsearch_integration.py \
        --ignore=tests/wireshark/test_tshark_executor.py \
        --cov --cov-report=term

# -- Stage 2: policy — every new function has a test ------------------------
if git rev-parse --verify origin/main >/dev/null 2>&1; then
    run_stage "test-accompaniment policy" \
        uv run python scripts/ci/check_test_accompaniment.py --base origin/main
else
    echo "SKIP: test-accompaniment (no origin/main ref)"
fi

# -- Stage 3: integration — trust boundaries against real ES ----------------
run_stage "integration (ES trust boundary)" \
    uv run python -m pytest tests/integration -q --tb=short --run-integration

# -- Stage 4: API — MCP-over-HTTP contract ----------------------------------
run_stage "api (MCP contract)" \
    uv run python -m pytest tests/api -q --tb=short --run-api

# -- Stage 5: E2E — full analyst journey -------------------------------------
run_stage "e2e (analyst journey)" \
    uv run python -m pytest tests/e2e -q --tb=short --run-e2e

# -- Stage 6 (opt-in): system tier against a BYO range ----------------------
if [ "$WITH_SYSTEM" = "1" ]; then
    run_stage "system (BYO ES + internet)" \
        uv run python -m pytest tests/system -q --tb=short --run-system
fi

echo ""
echo "==================== TEST SUITE SUMMARY ===================="
for i in "${!NAMES[@]}"; do
    printf "  %-34s %s\n" "${NAMES[$i]}" "${RESULTS[$i]}"
done
echo "============================================================"
exit "$overall"
