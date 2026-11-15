#!/bin/bash
# The scenarios, inside one platform container as the operator `op` (run.sh prepares it).
# Prints one "RESULT <scenario> <pass|FAIL> <detail>" line per scenario.
cd "$HOME/crowdsentinel" || exit 1
export CROWDSENTINEL_POSTURE_HOME="$HOME/ph"
run() { ./setup.sh --only posture --non-interactive --answers "$HOME/answers.yaml" "$@"; }
result() { echo "RESULT $1 $2 $3"; }
json() { python3 -c "import json,sys; r=json.load(sys.stdin); print(r.get('exit_code'), r.get('changed'), r.get('manual'))"; }

run --check --json > /tmp/c1.json 2>/tmp/c1.err; code=$?
if [ "$code" = 10 ] && [ ! -e "$HOME/ph" ]; then result S3-fresh-check pass "exit 10, home untouched"; else result S3-fresh-check FAIL "exit $code"; fi

start=$(date +%s); run --json > /tmp/i.json 2>/tmp/i.err; code=$?; took=$(( $(date +%s) - start ))
if [ "$code" = 0 ]; then result S1-fresh-install pass "exit 0 in ${took}s"; else result S1-fresh-install FAIL "exit $code: $(tail -c 300 /tmp/i.err; python3 -c "import json; r=json.load(open('/tmp/i.json')); print([(s['id'], s['detail'][:150]) for s in r['steps'] if s['status'] in ('failed','blocked')])" 2>/dev/null)"; fi

read -r code changed _ < <(run --json 2>/dev/null | json)
if [ "$code" = 0 ] && [ "$changed" = 0 ]; then result S2-rerun pass "exit 0, changed 0"; else result S2-rerun FAIL "exit $code changed $changed"; fi

run --check --json > /dev/null 2>&1; code=$?
if [ "$code" = 0 ]; then result S3-converged-check pass "exit 0"; else result S3-converged-check FAIL "exit $code"; fi

for fmt in json table summary; do "$HOME/crowdsentinel/.venv/bin/crowdsentinel" posture doctor -o $fmt > /tmp/doc.$fmt 2>&1 || true; done
if grep -q '"ready": true' /tmp/doc.json && grep -q 'STATUS' /tmp/doc.table && grep -q 'READY' /tmp/doc.summary; then result doctor-formats pass "$(head -1 /tmp/doc.summary)"; else result doctor-formats FAIL "$(head -2 /tmp/doc.summary)"; fi

echo "tenant: operator-edit" >> "$HOME/ph/config/posture.yaml"
sed -i 's/^  mcp_clients: \[none\]$/  mcp_clients: [none]\n  remediation_enabled: true/' "$HOME/answers.yaml"
read -r code _ manual < <(run --json 2>/dev/null | json)
if grep -q 'operator-edit' "$HOME/ph/config/posture.yaml" && [ -f "$HOME/ph/config/posture.yaml.new" ] && [ "$code" = 4 ]; then result S5-operator-edit pass "edit kept, posture.yaml.new written, exit 4"; else result S5-operator-edit FAIL "exit $code manual $manual"; fi
rm -f "$HOME/ph/config/posture.yaml.new"; sed -i '/remediation_enabled: true/d' "$HOME/answers.yaml"

flock "$HOME/ph/state/setup.lock" sleep 8 & holder=$!; sleep 1
run --json > /tmp/l.json 2>/tmp/l.err; code=$?; wait $holder
if [ "$code" = 1 ] && grep -q 'holds' /tmp/l.err; then result S6-concurrent pass "exit 1: $(grep -o 'another setup run holds.*' /tmp/l.err | head -1 | cut -c1-80)"; else result S6-concurrent FAIL "exit $code: $(tail -c 200 /tmp/l.err)"; fi

printf 'posture:\n  mcp_clients: [none]\n' > /tmp/bad.yaml; before=$(find "$HOME/ph" -newer /tmp/bad.yaml | wc -l)
./setup.sh --only posture --non-interactive --answers /tmp/bad.yaml > /tmp/b.out 2>&1; code=$?
after=$(find "$HOME/ph" -newer /tmp/bad.yaml | wc -l)
if [ "$code" = 2 ] && [ "$before" = "$after" ]; then result S10-missing-answer pass "exit 2, nothing changed ($(grep -o 'setup_version[^;]*' /tmp/b.out | head -1))"; else result S10-missing-answer FAIL "exit $code"; fi
