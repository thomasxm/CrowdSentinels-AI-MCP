#!/bin/bash
# Plan §16.9 setup scenarios 1, 2, 3, 5, 6 and 10 (user mode, a non-root operator) on controller
# platforms, each in a fresh container. Scenarios 4 (SIGKILL) and 11 (no secrets) run in the
# test suite (tests/posture/test_setup_faults.py); system mode has its own container run.
#
#   scripts/posture/acceptance/run.sh [--mirror DIR] IMAGE...
#   e.g. scripts/posture/acceptance/run.sh --mirror /srv/posture-mirror ubuntu:24.04 debian:12 rockylinux/rockylinux:9
#
# --mirror DIR serves pinned artefacts (layout <tool>/<version>/<file>, collections/<name>/<version>/<file>)
# from a container on a private network; artefacts are still checked against the lockfile.
# Needs docker and uv. Prints one "RESULT <scenario> <pass|FAIL> <detail>" line per scenario and
# exits 1 if any scenario failed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
mirror_dir=""
if [ "${1:-}" = "--mirror" ]; then mirror_dir=$2; shift 2; fi
[ $# -gt 0 ] || { echo "usage: $0 [--mirror DIR] IMAGE..." >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"; docker rm -f posture-acc-mirror >/dev/null 2>&1; docker network rm posture-acc >/dev/null 2>&1' EXIT
tar --exclude=.venv --exclude=.git --exclude=detection-rules --exclude=__pycache__ --exclude=docs/plans \
    -czf "$work/repo.tgz" -C "$root" .
uv_binary=$(readlink -f "$(command -v uv)")
docker network create posture-acc >/dev/null 2>&1
mirror_answer=""
if [ -n "$mirror_dir" ]; then
    base=$(python3 -c "import yaml,sys; e=yaml.safe_load(open(sys.argv[1]))['ee']; print(e['base_image']+'@'+e['base_digest'])" "$root/src/posture/setup/lock.yaml")
    docker run -d --name posture-acc-mirror --network posture-acc -v "$mirror_dir:/srv:ro" "$base" \
        python -m http.server 8899 --directory /srv >/dev/null
    mirror_answer='  tools: {mirror: "http://posture-acc-mirror:8899"}'
fi
failed=0
for image in "$@"; do
    name="posture-acc-$(echo "$image" | tr -c 'a-z0-9' '-' | cut -c1-30)"
    docker rm -f "$name" >/dev/null 2>&1
    if ! docker run -d --name "$name" --network posture-acc "$image" sleep 3600 >/dev/null || \
       ! docker exec "$name" true 2>/dev/null; then
        echo "PLATFORM $image"; echo "RESULT start FAIL $(docker logs "$name" 2>&1 | tail -1)"
        docker rm -f "$name" >/dev/null 2>&1; failed=1; continue
    fi
    docker cp "$work/repo.tgz" "$name:/tmp/repo.tgz" >/dev/null
    docker exec -i "$name" sh -c 'cat > /usr/local/bin/uv && chmod 755 /usr/local/bin/uv' < "$uv_binary"
    docker exec "$name" sh -c 'if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-client ca-certificates util-linux python3 >/dev/null 2>&1; else dnf install -y -q openssh-clients ca-certificates util-linux python3 tar gzip >/dev/null 2>&1; fi'
    docker cp "$here/scenarios.sh" "$name:/tmp/scenarios.sh" >/dev/null
    docker exec "$name" sh -c 'useradd -m op 2>/dev/null; mkdir -p /home/op/crowdsentinel && tar -xzf /tmp/repo.tgz -C /home/op/crowdsentinel'
    docker exec -e MIRROR="$mirror_answer" "$name" sh -c '
cat > /home/op/scope.yaml <<YAML
version: 1
authorised_by: "Acceptance test lead (lab)"
valid_from: "$(date -u -d "-1 day" +%Y-%m-%dT00:00:00+00:00)"
valid_until: "$(date -u -d "+30 days" +%Y-%m-%dT00:00:00+00:00)"
include: {cidrs: [192.0.2.0/24], fqdn_suffixes: [corp.example], ad_ous: []}
exclude: {cidrs: [], fqdn_suffixes: [], hosts: [], asset_classes: []}
network_scanning: {allowed: false}
YAML
printf "setup_version: 1\nposture:\n  scope_file: /home/op/scope.yaml\n%s\n  mcp_clients: [none]\n" "$MIRROR" > /home/op/answers.yaml
chown -R op:op /home/op'
    echo "PLATFORM $image $(docker exec "$name" sh -c '. /etc/os-release; echo "$PRETTY_NAME"')"
    docker exec -u op -e HOME=/home/op "$name" bash /tmp/scenarios.sh | tee "$work/out" | grep '^RESULT'
    grep -q '^RESULT .* FAIL ' "$work/out" && failed=1
    docker rm -f "$name" >/dev/null 2>&1
done
exit "$failed"
