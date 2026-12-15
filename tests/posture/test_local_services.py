"""The `services` scan layer: posture's pinned Nuclei, its no-login network checks only, run on each
host against its own listening sockets (src/posture/local_services.py, collect_services.yml)."""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path

import yaml

from src.posture import local_services
from src.posture.inventory.models import Host
from src.posture.scanners import nuclei

PLAYBOOK = Path(local_services.__file__).parent / "ansible" / "playbooks" / local_services.PLAYBOOK
PINNED = Path(
    os.environ.get("POSTURE_NUCLEI_TEMPLATES", "/nonexistent")
)  # an unpacked release, to check the real selection


def _template(root: Path, relative: str, tags: str, **extra) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"id": path.stem, "info": {"name": path.stem, "severity": "high", "tags": tags},
                                    "tcp": [{"host": ["{{Hostname}}"]}], **extra}))  # fmt: skip


def test_only_no_login_network_checks_are_chosen(tmp_path):
    _template(tmp_path, "network/exposures/exposed-redis.yaml", "network,redis,unauth,exposure")
    _template(tmp_path, "network/misconfig/unauth-psql.yaml", "network,postgresql,unauth,misconfig")
    _template(tmp_path, "network/cves/2022/CVE-2022-0543.yaml", "cve,network,redis,unauth")  # an exploit
    _template(tmp_path, "network/enumeration/psql-user-enum.yaml", "network,unauth,enum")  # guessing accounts
    _template(tmp_path, "network/misconfig/rough.yaml", "network,unauth,intrusive")  # never run
    _template(tmp_path, "network/misconfig/banner.yaml", "network,exposure")  # not a no-login check
    _template(tmp_path, "network/misconfig/runs-code.yaml", "network,unauth", code=[{"engine": ["sh"]}])
    _template(tmp_path, "http/misconfig/web-unauth.yaml", "http,unauth")  # not a network check
    chosen = [p.relative_to(tmp_path).as_posix() for p in local_services.select_templates(tmp_path)]
    assert chosen == ["network/exposures/exposed-redis.yaml", "network/misconfig/unauth-psql.yaml"]


def test_the_pinned_release_gives_the_redis_and_postgresql_checks():
    if not PINNED.is_dir():
        import pytest

        pytest.skip("set POSTURE_NUCLEI_TEMPLATES to an unpacked nuclei-templates release")
    chosen = {p.name for p in local_services.select_templates(PINNED)}
    assert {"exposed-redis.yaml", "unauth-psql.yaml", "mongodb-unauth.yaml"} <= chosen
    assert not [n for n in chosen if n.startswith("CVE-")], "no exploit template"


def test_the_archive_keeps_each_template_under_templates(tmp_path):
    _template(tmp_path, "network/exposures/exposed-redis.yaml", "network,redis,unauth")
    data = local_services.templates_archive(tmp_path, local_services.select_templates(tmp_path))
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        assert archive.getnames() == ["templates/network/exposures/exposed-redis.yaml"]


def test_nuclei_runs_with_the_network_layers_safety_switches_in_the_hosts_temporary_directory():
    from src.posture.config.models import PostureConfig

    argv = local_services.host_argv(PostureConfig().network)
    assert argv[0] == f"{local_services.TMP}/nuclei" and f"{local_services.TMP}/targets.txt" in argv
    for switch in ("-duc", "-ni", "-dr", "-ept", "-etags", "-rl", "-no-stdin"):
        assert switch in argv, switch
    assert set(nuclei.EXCLUDED_TAGS) <= set(argv[argv.index("-etags") + 1].split(","))


def test_matches_become_hardening_findings_said_to_be_from_the_host_itself():
    results = [{"template": "exposed-redis", "name": "Redis Server - Unauthenticated Access", "severity": "high",
                "matched": "127.0.0.1:6379", "address": "127.0.0.1", "cves": []}] * 2  # fmt: skip
    (found,) = local_services.findings("h1", results)
    assert found["layer"] == "hardening" and found["rule"]["id"] == "nuclei-local.exposed-redis"
    assert "127.0.0.1:6379, checked from the host itself" in found["title"]


def _host() -> Host:
    return Host(name="web01", host_id="web01", fqdn=None, addresses=("192.0.2.10",), groups=("linux",),
                asset_class="unknown", connection=None)  # fmt: skip


def test_a_host_of_another_architecture_is_not_run(tmp_path):
    row, found, coverage = local_services._judge(_host(), {"arch": {"stdout": "aarch64"}}, tmp_path)
    assert row["status"] == "not_run" and "x86_64" in row["detail"] and found == [] and coverage is None


def test_results_are_read_and_coverage_is_partial(tmp_path):
    line = {"template-id": "exposed-redis", "info": {"name": "Redis Server - Unauthenticated Access", "severity": "high"},
            "matched-at": "127.0.0.1:6379", "host": "127.0.0.1", "ip": "127.0.0.1", "type": "tcp"}  # fmt: skip
    (tmp_path / "web01").mkdir()
    (tmp_path / "web01" / "results.jsonl").write_text(json.dumps(line) + "\n")
    outputs = {"arch": {"stdout": "x86_64"}, "targets": {"stdout": "127.0.0.1:6379\n127.0.0.1:22"},
               "checks": {"rc": 0}, "fetch": {"changed": True}}  # fmt: skip
    row, found, coverage = local_services._judge(_host(), outputs, tmp_path)
    assert row["status"] == "scanned" and "2 listening sockets" in row["detail"]
    assert [f["rule"]["id"] for f in found] == ["nuclei-local.exposed-redis"] and coverage["complete"] is False
    row, _, _ = local_services._judge(_host(), {**outputs, "checks": {"rc": 2, "stderr": "boom"}}, tmp_path)
    assert row["status"] == "failed" and "boom" in row["detail"]


def test_the_playbook_leaves_nothing_on_the_host_and_writes_nowhere_else():
    play = yaml.safe_load(PLAYBOOK.read_text())[0]
    (_arch, block) = play["tasks"]
    assert block["block"][0]["ansible.builtin.tempfile"]["state"] == "directory"
    assert block["always"][0]["ansible.builtin.file"]["state"] == "absent"
    checks = next(t for t in block["block"] if t["name"] == "collect: checks")
    assert checks["environment"]["HOME"] == "{{ posture_tmp.path }}"
    assert "posture_collect_services_argv" in checks["ansible.builtin.command"]["argv"]
    copies = [t["ansible.builtin.copy"]["src"] for t in block["block"] if "ansible.builtin.copy" in t]
    assert copies == ["{{ posture_run_dir }}/inputs/nuclei", "{{ posture_run_dir }}/inputs/templates.tar.gz"]


def test_every_playbook_input_passes_the_runners_filter():
    from src.posture.executors.runner import INPUT_PREFIXES

    names = {"posture_collect_max_bytes", "posture_collect_services_argv", "posture_collect_services_tmp",
             "posture_collect_services_timeout"}  # fmt: skip
    assert all(name.startswith(INPUT_PREFIXES) for name in names)
    text = PLAYBOOK.read_text()
    assert "posture_services_" not in text and all(n in text for n in names - {"posture_collect_max_bytes"})


def _targets(tmp_path: Path, listening: str, own: str) -> list[str]:
    import subprocess

    play = yaml.safe_load(PLAYBOOK.read_text())[0]
    task = next(t for t in play["tasks"][1]["block"] if t["name"] == "collect: targets")
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "ss").write_text(
        f"#!/bin/sh\nprintf '%s\\n' {' '.join(repr(f'LISTEN 0 128 {a} 0.0.0.0:*') for a in listening.split())}\n"
    )
    (stub / "ip").write_text(
        f"#!/bin/sh\nprintf '%s\\n' {' '.join(repr(f'2: eth0 inet {a}/24 brd x') for a in own.split())}\n"
    )
    for tool in ("ss", "ip"):
        (stub / tool).chmod(0o755)
    ran = subprocess.run(["/bin/sh", "-c", task["ansible.builtin.shell"]["cmd"]], capture_output=True, text=True,
                         cwd=tmp_path, timeout=30, env={"PATH": f"{stub}:/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
    return ran.stdout.split()


def test_the_targets_are_only_the_hosts_own_addresses(tmp_path):
    # 198.51.100.7 is a VIP bound with ip_nonlocal_bind that another host holds: never a target
    found = _targets(tmp_path, "0.0.0.0:6379 192.0.2.10:5432 198.51.100.7:443 127.0.0.53:53", "192.0.2.10")
    assert found == ["127.0.0.1:6379", "127.0.0.53:53", "192.0.2.10:5432"], found


def test_the_releases_ignored_tags_are_never_chosen(tmp_path):
    _template(tmp_path, "network/exposures/exposed-redis.yaml", "network,redis,unauth")
    _template(tmp_path, "network/misconfig/txt.yaml", "network,unauth,txt-service")
    (tmp_path / ".nuclei-ignore").write_text("tags:\n  - txt-service\n")
    chosen = [p.name for p in local_services.select_templates(tmp_path)]
    assert chosen == ["exposed-redis.yaml"], chosen
