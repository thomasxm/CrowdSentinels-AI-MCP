"""Scale harness (plan spike S12): measure posture against many SSH hosts at several fork counts.

Not collected by pytest. Run by hand on a controller with Docker:

    uv run python tests/posture/scale_harness.py --home DIR --hosts 40 --forks 5,10,20 \\
        --layers check_access,integrity,os_packages --key PRIVATE_KEY --image posture-ssh-target:lab

It starts N containers from an image whose `scan` user accepts KEY (sshd, Python), writes a posture
home (inventory, known_hosts from the containers' host keys, scope, posture.yaml with `forks`),
runs the real CLI for each layer and fork count, and prints a Markdown table with:
- wall time and seconds per host;
- the hosts ok and failed;
- the controller's peak memory, and its load average after the run.

The containers are removed at the end, even after a failure. The home must already hold the
tools and fresh vulnerability data for os_packages (`posture tools install`, `posture data
refresh`, or a copy of another home's).
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

NETWORK = "posture-scale"
SUBNET = "198.51.100.0/24"  # a documentation range (RFC 5737) as a local bridge; the scope covers exactly this
PREFIX = "posture-scale-"
COMMANDS = {
    "check_access": ["check-access", "all"],
    "integrity": ["scan", "all", "--layer", "integrity"],
    "os_packages": ["scan", "all", "--layer", "os_packages"],
    "triage": ["scan", "all", "--layer", "triage"],
}


def _docker(*args: str, check: bool = True) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check).stdout.strip()


def start(count: int, image: str) -> list[tuple[str, str, str]]:
    """(name, address, host key line) for `count` fresh containers."""
    _docker("network", "create", "--subnet", SUBNET, NETWORK, check=False)
    hosts = []
    for index in range(count):
        name = f"{PREFIX}{index:03d}"
        _docker("rm", "-f", name, check=False)
        _docker("run", "-d", "--name", name, "--network", NETWORK, "--memory", "128m", image)
    time.sleep(3)
    for index in range(count):
        name = f"{PREFIX}{index:03d}"
        address = _docker("inspect", name, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
        for _ in range(20):
            key = _docker("exec", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub", check=False)
            if key:
                break
            time.sleep(0.5)
        hosts.append((name, address, " ".join(key.split()[:2])))
    return hosts


def stop(count: int) -> None:
    names = [f"{PREFIX}{index:03d}" for index in range(count)]
    subprocess.run(["docker", "rm", "-f", *names], capture_output=True, check=False)
    subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True, check=False)


def configure(home: Path, hosts: list[tuple[str, str, str]], key: Path, forks: int) -> None:
    (home / "config").mkdir(parents=True, exist_ok=True)
    (home / "ssh").mkdir(mode=0o700, parents=True, exist_ok=True)
    (home / "ssh" / "known_hosts").write_text("".join(f"{address} {line}\n" for _, address, line in hosts))
    (home / "ssh" / "known_hosts").chmod(0o600)
    inventory = home / "scale-inventory.yml"
    lines = ["all:", "  hosts:"]
    lines += [f"    {name}: {{ansible_host: {address}, ansible_user: scan, ansible_ssh_private_key_file: {key}}}"
              for name, address, _ in hosts]  # fmt: skip
    inventory.write_text("\n".join(lines) + "\n")
    config = home / "config" / "posture.yaml"
    config.write_text(
        "config_version: 1\n"
        f"inventory: {{sources: [{inventory}]}}\n"
        f'executor: {{ansible_runner: {{forks: {forks}, ee: {{mode: "off"}}}}}}\n'
    )


def import_scope(home: Path) -> None:
    scope = home / "scale-scope.yaml"
    scope.write_text(
        'version: 1\nauthorised_by: "posture scale harness (lab)"\n'
        'valid_from: "2026-01-01T00:00:00+00:00"\nvalid_until: "2027-12-31T00:00:00+00:00"\n'
        f"include: {{cidrs: [{SUBNET}], fqdn_suffixes: [], ad_ous: []}}\n"
    )
    env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(home)}
    cli = shutil.which("crowdsentinel") or "crowdsentinel"
    subprocess.run([cli, "posture", "scope", "import", str(scope)], capture_output=True, env=env, check=True)


def measure(home: Path, layer: str) -> dict[str, object]:
    """One CLI run in a child process; its wall time, peak memory and per-host outcome."""
    env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(home)}
    cli = shutil.which("crowdsentinel") or "crowdsentinel"
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    started = time.monotonic()
    done = subprocess.run(
        [cli, "posture", *COMMANDS[layer], "-o", "json"], capture_output=True, text=True, env=env, check=False
    )
    seconds = time.monotonic() - started
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    try:
        rows = json.loads(done.stdout).get("results", [])
    except ValueError:
        rows = []
    ok = sum(1 for r in rows if r.get("status") in {"ok", "scanned"})
    return {"layer": layer, "seconds": round(seconds, 1), "ok": ok, "failed": len(rows) - ok,
            "peak_rss_mb": round(max(peak, before) / 1024), "load1": round(os.getloadavg()[0], 1),
            "exit": done.returncode}  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--hosts", type=int, default=20)
    parser.add_argument("--forks", default="5,10,20")
    parser.add_argument("--layers", default="check_access,integrity")
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--image", default="posture-ssh-target:lab")
    args = parser.parse_args()
    forks = [int(f) for f in args.forks.split(",")]
    layers = [layer for layer in args.layers.split(",") if layer in COMMANDS]
    rows = []
    try:
        hosts = start(args.hosts, args.image)
        for index, fork in enumerate(forks):
            configure(args.home, hosts, args.key, fork)
            if index == 0:
                import_scope(args.home)
            for layer in layers:
                result = {"hosts": args.hosts, "forks": fork, **measure(args.home, layer)}
                result["s_per_host"] = round(float(result["seconds"]) / args.hosts, 2)
                rows.append(result)
                print(json.dumps(result), file=sys.stderr, flush=True)
    finally:
        stop(args.hosts)
    keys = ("hosts", "forks", "layer", "seconds", "s_per_host", "ok", "failed", "peak_rss_mb", "load1", "exit")
    print("| " + " | ".join(keys) + " |\n|" + "---|" * len(keys))
    for row in rows:
        print("| " + " | ".join(str(row[k]) for k in keys) + " |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
