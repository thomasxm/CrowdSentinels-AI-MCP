#!/usr/bin/env bash
# Every job of .github/workflows/ci.yml and test-suite.yml, run on this machine: GitHub Actions is
# not used to examine changes (its minutes cost money). Same commands and the same pass/fail rules
# as the workflows; where a job cannot run the same way here, the difference is printed.
#
#   scripts/ci/local_ci.sh                  every job, the tests on this Python
#   scripts/ci/local_ci.sh --matrix         the tests on Python 3.10, 3.11 and 3.12 as well (one
#                                           --matrix run at a time per checkout: they share .venv-<version>)
#   scripts/ci/local_ci.sh lint secrets     only the named jobs
#   BASE=origin/main scripts/ci/local_ci.sh policy
#
# Jobs: lint types tests cli tiers posture-static sast secrets policy lockfile dast
# Not run: ci.yml's codeql job (continue-on-error there, so it never fails CI).
# Needs: uv, git, docker (tiers, dast), pwsh (PSScriptAnalyzer), shellcheck, nuclei (dast).
# shellcheck disable=SC2329  # the job_* functions are called by name, from the job list
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}" || exit 2
BASE="${BASE:-origin/main}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/local-ci.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT
MATRIX=0
RESULTS=()

log() { printf '\n==== %s\n' "$*"; }
record() { RESULTS+=("$(printf '%-16s %s' "$1" "$2")"); }

job_lint() {  # ci.yml lint: ruff check gates; ruff format only warns
  uvx ruff check src/ tests/ \
    --select E,F,W,I,UP,B,SIM,C4,PIE,PT,RET,ERA \
    --ignore E501,E402,F841,B904,B011,B905,PT011,PT015,PT017,PT018,SIM102,SIM103,SIM105,SIM108,SIM115,SIM118,B007,B024,C414,C401,ERA001,W293,RET504,PIE790,PIE810,PT003,PT006,PT009,PT019,PT027,RET505 \
    || return 1
  uvx ruff format --check src/ tests/ >/dev/null 2>&1 || echo "warning (non-blocking, as in CI): ruff format would change files"
}

job_types() {  # ci.yml typecheck, non-blocking there. CI passes `--level basic`, which pyright
  # refuses ("specify error or warning"), so CI never type-checks; here pyright runs at --level error
  uvx pyright src/ --level error >"${WORK}/pyright.txt" 2>&1 || echo "warning (non-blocking, as in CI): pyright reports errors"
  tail -1 "${WORK}/pyright.txt"
}

# Every run has the posture extra: without it tests/posture/conftest.py skips the posture tests
# (3,500 of them) and the 58% coverage gate can still pass.
RUN=(uv run --extra posture)

job_tests() {  # test-suite.yml unit-coverage (and ci.yml tests): the suite with the coverage gate
  # CI's timeout-minutes: 30 (a hung test fails the job instead of running for hours)
  timeout 1800 "${RUN[@]}" python -m pytest tests/ -q --tb=short -o faulthandler_timeout=600 \
    --ignore=tests/test_live_elasticsearch_integration.py \
    --ignore=tests/wireshark/test_tshark_executor.py \
    --cov --cov-report=term:skip-covered -p no:cacheprovider | tail -4 || return 1
  if [ "${MATRIX}" = 1 ]; then
    local version
    for version in 3.10 3.11 3.12; do
      log "tests on Python ${version}"
      # each version in its own environment, never the worktree's .venv (other runs use it), and in
      # the checkout itself: posture setup knows a source checkout by its venv's parent folder
      # (checkout_root), so a venv elsewhere fails its system-mode tests. uv makes it git-ignored.
      UV_PROJECT_ENVIRONMENT="${ROOT}/.venv-${version}" timeout 1800 "${RUN[@]}" --python "${version}" \
        python -m pytest tests/ -q --tb=short -p no:cacheprovider \
        --ignore=tests/test_live_elasticsearch_integration.py \
        --ignore=tests/wireshark/test_tshark_executor.py | tail -2 || return 1
    done
  fi
}

job_cli() {  # ci.yml cli-tests
  "${RUN[@]}" pytest tests/cli/ -q --tb=short -p no:cacheprovider | tail -2
}

job_tiers() {  # test-suite.yml integration-api and e2e (testcontainers: docker)
  docker info >/dev/null 2>&1 || { echo "docker is not available"; return 1; }
  "${RUN[@]}" python -m pytest tests/integration -q --tb=short --run-integration -p no:cacheprovider | tail -2 || return 1
  "${RUN[@]}" python -m pytest tests/api -q --tb=short --run-api -p no:cacheprovider | tail -2 || return 1
  "${RUN[@]}" python -m pytest tests/e2e -q --tb=short --run-e2e -p no:cacheprovider | tail -2
}

job_posture_static() {  # ci.yml posture-static
  uvx --from ansible-lint==26.11.0 ansible-galaxy collection install ansible.windows:==3.9.2 >/dev/null || return 1
  uvx --from ansible-lint==26.11.0 ansible-lint src/posture/ansible/playbooks/ || return 1
  uv run --no-project --with pyyaml python scripts/ci/extract_posture_powershell.py "${WORK}/posture-ps" || return 1
  # PSScriptAnalyzer 1.22 needs PowerShell 7.2.11 or later: an older local pwsh runs it in a container
  local analyze="\$ErrorActionPreference = 'Stop'
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer | Where-Object Version -eq '1.22.0')) {
      Install-Module PSScriptAnalyzer -RequiredVersion 1.22.0 -Force -Scope CurrentUser }
    Import-Module PSScriptAnalyzer -RequiredVersion 1.22.0
    \$found = @(Invoke-ScriptAnalyzer -Path /ps -Severity Error,Warning)
    if (\$found.Count -gt 0) { \$found | Format-Table RuleName,ScriptName,Line,Message -AutoSize | Out-String -Width 220; exit 1 }
    'PSScriptAnalyzer: no findings in ' + @(Get-ChildItem /ps).Count + ' scripts'"
  # shellcheck disable=SC2016  # a PowerShell expression, not a shell one
  if pwsh -NoProfile -Command '$PSVersionTable.PSVersion -ge [version]"7.2.11"' 2>/dev/null | grep -q True; then
    pwsh -NoProfile -Command "${analyze//\/ps/${WORK}/posture-ps}" || return 1
  else
    docker run --rm -v "${WORK}/posture-ps:/ps:ro" mcr.microsoft.com/powershell:7.4-ubuntu-22.04 \
      pwsh -NoProfile -Command "${analyze}" || return 1
  fi
  shellcheck setup.sh scripts/posture/acceptance/*.sh || return 1
  uv run --no-project --with pyyaml python scripts/ci/check_posture_shell.py  # the shell inside the playbooks
}

job_sast() {  # ci.yml sast: bandit HIGH and semgrep ERROR fail
  uvx bandit -r src/ -f json -o "${WORK}/bandit.json" -q || true
  python3 - "${WORK}/bandit.json" <<'PYEOF' || return 1
import json, sys
high = [i for i in json.load(open(sys.argv[1])).get("results", []) if i.get("issue_severity", "").upper() == "HIGH"]
for i in high:
    print(f"bandit HIGH {i['filename']}:{i['line_number']} [{i['test_id']}] {i['issue_text']}")
print(f"bandit: {len(high)} HIGH")
sys.exit(1 if high else 0)
PYEOF
  # CI uses `--config auto`, which needs semgrep's metrics on; here the registry's default rules,
  # plus the rule CI failed on before, with metrics off
  uvx semgrep scan --config p/default \
    --config r/python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query \
    --metrics=off src/ --json -o "${WORK}/semgrep.json" >/dev/null 2>&1 || true
  python3 - "${WORK}/semgrep.json" <<'PYEOF'
import json, os, sys
if not os.path.exists(sys.argv[1]):
    sys.exit("semgrep wrote no results: it did not run")
data = json.load(open(sys.argv[1]))
if data.get("errors"):  # a scan that failed (a rule set not fetched, a parse error) is not a clean scan
    for e in data["errors"][:5]:
        print(f"semgrep error: {str(e.get('message', e))[:200]}")
    sys.exit("semgrep did not run cleanly")
results = data.get("results", [])
errors = [r for r in results if r.get("extra", {}).get("severity", "").upper() == "ERROR"]
for r in errors:
    print(f"semgrep ERROR {r['path']}:{r['start']['line']} [{r['check_id']}]")
print(f"semgrep: {len(results)} findings, {len(errors)} ERROR")
sys.exit(1 if errors else 0)
PYEOF
}

job_secrets() {  # ci.yml secrets: a finding in src/ that is not in .secrets.baseline fails
  uvx --from detect-secrets detect-secrets scan --exclude-files '\.venv[^/]*/.*' --exclude-files 'uv\.lock' \
    --exclude-files 'detection-rules/.*' --exclude-files '.*\.pyc' >"${WORK}/secrets.json" || return 1
  python3 - "${WORK}/secrets.json" <<'PYEOF'
import json, sys
scan, base = json.load(open(sys.argv[1])), json.load(open(".secrets.baseline"))
known = {(f, s.get("hashed_secret")) for f, ss in base.get("results", {}).items() for s in ss}
new = [(f, s["line_number"], s["type"]) for f, ss in scan["results"].items() if f.startswith("src/")
       for s in ss if (f, s.get("hashed_secret")) not in known]
for f, line, kind in new:
    print(f"new secret {f}:{line} ({kind})")
print(f"secrets: {len(new)} new in src/")
sys.exit(1 if new else 0)
PYEOF
}

base_ok() {
  git fetch -q origin main 2>/dev/null || true
  git rev-parse --verify --quiet "${BASE}^{commit}" >/dev/null || { echo "base ${BASE} is not a commit here"; return 1; }
}

job_policy() {  # test-suite.yml test-accompaniment
  base_ok || return 1
  python3 scripts/ci/check_test_accompaniment.py --base "${BASE}"
}

job_lockfile() {  # ci.yml cli-tests: the lockfile re-derived when the branch differs there (network)
  base_ok || return 1
  # as CI (`git diff FETCH_HEAD HEAD`): the two trees, not only this branch's own commits
  if git diff --name-only "${BASE}" HEAD -- src/posture/setup/lock.yaml scripts/posture/update_lock.py \
      src/posture/toolstore/lockfile.py | grep -q .; then
    "${RUN[@]}" python scripts/posture/update_lock.py --check
  else
    echo "posture lockfile unchanged against ${BASE}: not re-derived"
  fi
}

dast_cleanup() {
  trap - RETURN INT TERM
  [ -n "${DAST_SERVER:-}" ] && { kill "${DAST_SERVER}" 2>/dev/null; wait "${DAST_SERVER}" 2>/dev/null; }
  [ -n "${DAST_ES:-}" ] && docker stop "${DAST_ES}" >/dev/null 2>&1
  DAST_SERVER="" DAST_ES=""
}

job_dast() {  # ci.yml dast-nuclei: findings are warnings, as in CI
  if ! docker info >/dev/null 2>&1 || ! command -v nuclei >/dev/null; then
    echo "needs docker and nuclei"
    return 1
  fi
  # free ports, so a second run or a leftover never answers in this run's place
  local port es_port ready=0
  read -r port es_port < <(python3 -c 'import socket
s = [socket.socket() for _ in range(2)]
[x.bind(("127.0.0.1", 0)) for x in s]
print(*(x.getsockname()[1] for x in s))')
  DAST_ES="" DAST_SERVER=""
  # stopped however the job ends: an error, Ctrl-C (a job started with & ignores SIGINT), a kill
  trap 'dast_cleanup' RETURN
  trap 'dast_cleanup; exit 130' INT TERM
  DAST_ES="$(docker run -d --rm -p "127.0.0.1:${es_port}:9200" -e discovery.type=single-node \
    -e xpack.security.enabled=false -e ES_JAVA_OPTS='-Xms512m -Xmx512m' \
    docker.elastic.co/elasticsearch/elasticsearch:8.17.2)" || return 1
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:${es_port}/_cluster/health" >/dev/null && break; sleep 2; done
  # CI's environment: no TLS to the test cluster, high-risk tools off
  ELASTICSEARCH_HOSTS="http://127.0.0.1:${es_port}" VERIFY_CERTS=false DISABLE_HIGH_RISK_OPERATIONS=true \
    "${RUN[@]}" crowdsentinel-mcp-server --transport streamable-http --host 127.0.0.1 --port "${port}" \
    >"${WORK}/mcp.log" 2>&1 &
  DAST_SERVER=$!
  for _ in $(seq 1 30); do
    if curl -sf --max-time 3 -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
      -d '{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"local-ci","version":"1.0"}},"id":1}' \
      "http://127.0.0.1:${port}/mcp/" >/dev/null 2>&1; then ready=1; break; fi
    sleep 2
  done
  if [ "${ready}" != 1 ] || ! kill -0 "${DAST_SERVER}" 2>/dev/null; then  # a dead server would scan as clean
    echo "the MCP server did not come up (log: ${WORK}/mcp.log):"; tail -5 "${WORK}/mcp.log"
    return 1
  fi
  nuclei -t tests/dast/nuclei-templates/ -u "http://127.0.0.1:${port}" -jsonl -o "${WORK}/nuclei.jsonl" \
    -severity info,low,medium,high,critical -timeout 10 -retries 1 -rate-limit 10 -duc -silent >/dev/null || true
  python3 - "${WORK}/nuclei.jsonl" <<'PYEOF'
import json, os, sys
path = sys.argv[1]
found = [json.loads(line) for line in open(path) if line.strip()] if os.path.exists(path) else []
high = [f for f in found if f.get("info", {}).get("severity", "").lower() in ("high", "critical")]
for f in high:
    print(f"warning: nuclei {f['info']['severity']} {f.get('template-id')} at {f.get('matched-at')}")
print(f"nuclei: {len(found)} findings, {len(high)} HIGH/CRITICAL (warnings, as in CI)")
PYEOF
}

ALL=(lint types tests cli tiers posture-static sast secrets policy lockfile dast)
WANTED=()
for arg in "$@"; do
  case "${arg}" in
    --matrix) MATRIX=1 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) WANTED+=("${arg}") ;;
  esac
done
[ "${#WANTED[@]}" -gt 0 ] || WANTED=("${ALL[@]}")
if [ "${MATRIX}" = 1 ] && command -v flock >/dev/null 2>&1; then
  # every --matrix run in this checkout uses the same .venv-<version> folders: one run at a time
  exec 9>"${ROOT}/.venv-matrix.lock"
  flock -n 9 || { echo "local_ci: another --matrix run in this checkout is using its .venv-<version> folders" >&2; exit 2; }
fi

FAILED=0
for job in "${WANTED[@]}"; do
  fn="job_${job//-/_}"
  if ! declare -F "${fn}" >/dev/null; then echo "unknown job: ${job} (jobs: ${ALL[*]})"; exit 2; fi
  log "${job}"
  started=$SECONDS
  if "${fn}"; then record "${job}" "PASS ($((SECONDS - started))s)"; else record "${job}" "FAIL ($((SECONDS - started))s)"; FAILED=1; fi
done

log "summary"
printf '%s\n' "${RESULTS[@]}"
exit "${FAILED}"
