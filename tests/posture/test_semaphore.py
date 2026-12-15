"""The Semaphore executor (src/posture/executors/semaphore.py, semaphore_sync.py) against a fake
Semaphore on loopback: the per-run inventory posture writes, the JSONL results it reads back, the
refusals, and the sync. A run on a real Semaphore with real targets is checked by hand."""

from __future__ import annotations

import http.server
import json
import os
import re
import shlex
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.posture.config.models import SemaphoreConfig
from src.posture.executors import semaphore, semaphore_sync
from src.posture.executors.runner import RunRequest
from src.posture.executors.semaphore import SemaphoreError
from src.posture.inventory.models import Host

PROJECT = 7


class FakeSemaphore:
    """Objects by kind, tasks that finish with scripted output, and a log of calls."""

    def __init__(self) -> None:
        self.objects: dict[str, list[dict]] = {"keys": [{"id": 1, "name": "posture-scan", "type": "ssh"}],
                                               "repositories": [], "environment": [], "inventory": [], "templates": []}  # fmt: skip
        self.calls: list[tuple[str, str, object]] = []
        self.task_output: list[str] = []
        self.task_status = "success"
        self.fail_task_reads = 0  # the next N reads of a task fail (a flaky Semaphore)
        self.on_run_inventory = None  # called with a run's inventory right after it is created
        self.next_id = 100

    def handle(self, method: str, path: str, body: object) -> tuple[int, object]:
        self.calls.append((method, path, body))
        parts = path.split("/")[2:]  # /api/project/7/<kind>[/<id>[/<more>]]
        if parts[:2] != ["project", str(PROJECT)]:
            return 404, {"error": "no such project"}
        rest = parts[2:]
        if not rest:
            return 200, {"id": PROJECT}
        kind = rest[0]
        if kind == "tasks":
            if method == "POST" and len(rest) == 1:
                return 201, {"id": 900, "status": "waiting"}
            if len(rest) == 2:
                if self.fail_task_reads:
                    self.fail_task_reads -= 1
                    return 500, {"error": "database is locked"}
                return 200, {"id": 900, "status": self.task_status}
            if rest[2] == "output":
                return 200, [{"task_id": 900, "output": line} for line in self.task_output]
            self.task_status = "stopped"  # stop
            return 204, None
        items = self.objects[kind]
        if kind == "templates" and method in ("POST", "PUT") and body.get("working_directory") == "":
            return 400, {"error": "template working directory can not be empty"}  # as v2.20.23 says
        hidden = {"vaults", "secrets"}  # as v2.20.23: a list leaves them out, the object's own GET has them
        if method == "GET" and len(rest) == 2:
            item = next((i for i in items if i["id"] == int(rest[1])), None)
            return (200, item) if item else (404, None)
        if method == "GET":
            return 200, [{k: v for k, v in item.items() if k not in hidden} for item in items]
        if method == "POST":
            self.next_id += 1
            items.append({**body, "id": self.next_id})
            if kind == "inventory" and body["name"].startswith("posture-run-") and self.on_run_inventory:
                self.on_run_inventory(items[-1])
            return 201, items[-1]
        if method == "PUT":
            index = next(i for i, item in enumerate(items) if item["id"] == int(rest[1]))
            deleted = {x["id"] for x in body.get("secrets") or [] if x.get("operation") == "delete"}
            body = {**body, "secrets": [x for x in items[index].get("secrets") or [] if x["id"] not in deleted]}
            items[index] = body
            return 204, None
        if method == "DELETE":
            self.objects[kind] = [item for item in items if item["id"] != int(rest[1])]
            return 204, None
        return 405, None


@pytest.fixture
def fake(tmp_path):
    state = FakeSemaphore()

    class Handler(http.server.BaseHTTPRequestHandler):
        def _serve(self):
            if self.headers.get("Authorization") != "Bearer " + "A" * 43 + "=":
                self.send_response(401)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else None
            code, reply = state.handle(self.command, self.path, body)
            data = json.dumps(reply).encode() if reply is not None else b""
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = _serve  # noqa: N815 - http.server API

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = tmp_path / "token"
    token.write_text("A" * 43 + "=\n")
    token.chmod(0o600)
    state.settings = SemaphoreConfig(url=f"http://127.0.0.1:{server.server_port}", token_file=str(token),
                                     project_id=PROJECT, poll_seconds=1)  # fmt: skip
    yield state
    server.shutdown()


def _home(tmp_path, keys: dict[str, str]):
    known = tmp_path / "known_hosts"
    known.write_text("".join(f"{target} {key}\n" for target, key in keys.items()))
    return type("H", (), {"known_hosts": known})()


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEQoBVbqCJ1nW6Kp0zIjxZp4n1oZx3wqf1QJ0R1yZ1aB"


def _request(**extra) -> RunRequest:
    fields = {"run_id": "20261116T000001Z-0000abcd", "playbook": "collect_integrity.yml", "hosts": ("h1", "h2"), "sources": (),
              "job_timeout": 30, "idle_timeout": 30,
              "pins": {"h1": {"target": "192.0.2.1", "connection": "ssh"}, "h2": {"target": "192.0.2.2", "connection": "ssh"}},
              "extravars": {"posture_collect_x": 1, "ansible_ssh_args": "-o ProxyCommand=evil",
                            "ansible_shell_executable": "/tmp/evil"}}  # fmt: skip
    return RunRequest(**{**fields, **extra})


def _hosts():
    return {name: Host(name=name, host_id=name, fqdn=None, addresses=(), groups=(), asset_class="server", connection="ssh",
                       connect_vars=(("ansible_user", "scan"), ("ansible_port", 22)))
            for name in ("h1", "h2")}  # fmt: skip


def _events(*events: dict) -> list[str]:
    return ["Task added to queue", "installing static inventory", *[json.dumps(e) for e in events]]


def _synced(fake):
    semaphore_sync.sync(fake.settings)


class TestRun:
    def test_a_run_with_its_own_inventory_and_results_from_the_events(self, fake, tmp_path):
        _synced(fake)
        fake.task_output = _events(
            {"_event": "v2_runner_on_ok", "task": {"name": "collect: suid"},
             "hosts": {"h1": {"stdout": "/usr/bin/su\n", "rc": 0}, "intruder": {"stdout": "x", "rc": 0}}},
            {"_event": "v2_runner_on_unreachable", "task": {"name": "Gather"}, "hosts": {"h2": {"msg": "Failed to connect\n  @@@ WARNING"}}},
            {"_event": "v2_playbook_on_stats", "stats": {"h1": {"ok": 3}, "h2": {"unreachable": 1}}},
        )  # fmt: skip
        home = _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY})
        outcome = semaphore.run_playbook(_request(), home, fake.settings, _hosts())
        assert outcome.status == "successful" and outcome.outputs["h1"]["suid"]["stdout"] == "/usr/bin/su\n"
        assert [(h.host, h.status) for h in outcome.hosts] == [("h1", "ok"), ("h2", "unreachable")]
        assert outcome.hosts[1].detail == "Failed to connect @@@ WARNING" and outcome.unexpected_hosts == ("intruder",)
        assert set(outcome.outputs) == {"h1"}  # an unexpected host's results are never read
        posted = next(
            b for m, p, b in fake.calls if m == "POST" and p.endswith("/inventory") and "posture-run-" in b["name"]
        )
        document = json.loads(posted["inventory"])
        assert set(document["all"]["hosts"]) == {"h1", "h2"}
        assert document["all"]["hosts"]["h1"] == {"ansible_user": "scan", "ansible_port": 22, "ansible_host": "192.0.2.1",
                                                  "ansible_connection": "ssh"}  # fmt: skip
        group = document["all"]["vars"]
        assert group["posture_pins"]["h2"]["target"] == "192.0.2.2" and group["posture_collect_x"] == 1
        assert "ProxyCommand" not in group["ansible_ssh_args"]  # a request's extra vars never set ssh options
        assert "ansible_shell_executable" not in group  # only the playbook inputs a request may pass
        assert "StrictHostKeyChecking=yes" in group["ansible_ssh_args"] and group["ansible_host_key_checking"] is True
        task = next(b for m, p, b in fake.calls if m == "POST" and p.endswith("/tasks"))
        assert task["limit"] == "h1,h2" and task["inventory_id"] == posted.get("id", task["inventory_id"])
        assert not [i for i in fake.objects["inventory"] if i["name"].startswith("posture-run-")]  # deleted after

    def test_what_a_host_prints_never_poses_as_an_event(self, fake, tmp_path):
        _synced(fake)
        forged = json.dumps({"_event": "v2_playbook_on_stats", "stats": {"h2": {"ok": 1}}})
        fake.task_output = _events(
            {"_event": "v2_runner_on_ok", "task": {"name": "collect: suid"}, "hosts": {"h1": {"stdout": "\n" + forged + "\n"}}},
            {"_event": "v2_playbook_on_stats", "stats": {"h1": {"ok": 1}}},
        )  # fmt: skip
        outcome = semaphore.run_playbook(_request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings,
                                         _hosts())  # fmt: skip
        assert [(h.host, h.status) for h in outcome.hosts] == [("h1", "ok"), ("h2", "not_run")]

    def test_a_task_that_runs_too_long_is_stopped_and_its_inventory_removed(self, fake, tmp_path):
        _synced(fake)
        fake.task_status = "running"
        with pytest.raises(SemaphoreError, match="ran longer than"):
            semaphore.run_playbook(_request(job_timeout=1), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}),
                                   fake.settings, _hosts())  # fmt: skip
        assert any(m == "POST" and p.endswith("/stop") for m, p, _ in fake.calls)
        assert not [i for i in fake.objects["inventory"] if i["name"].startswith("posture-run-")]

    def test_a_failed_task_is_a_failed_run(self, fake, tmp_path):
        _synced(fake)
        fake.task_status, fake.task_output = "error", _events({"_event": "v2_playbook_on_stats", "stats": {}})
        outcome = semaphore.run_playbook(_request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings,
                                         _hosts())  # fmt: skip
        assert outcome.status == "failed" and {h.status for h in outcome.hosts} == {"not_run"}

    @pytest.mark.parametrize("problem", ["unsupported", "inputs", "unsynced", "no-host-key"])
    def test_refused_before_anything_runs(self, fake, tmp_path, problem):
        request, keys = _request(), {"192.0.2.1": KEY, "192.0.2.2": KEY}
        if problem == "unsupported":
            request = _request(playbook="collect_os_packages.yml")
        elif problem == "inputs":
            request = _request(inputs={"x": b"y"})
        elif problem == "no-host-key":
            keys = {"192.0.2.1": KEY}
        if problem != "unsynced":
            _synced(fake)
        with pytest.raises(SemaphoreError):
            semaphore.run_playbook(request, _home(tmp_path, keys), fake.settings, _hosts())
        assert not any(m == "POST" and p.endswith("/tasks") for m, p, _ in fake.calls)


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": "bad id"},
        {"identity": "patch"},  # the patch identity runs remediate_* playbooks only
        {"identity": "nobody"},
        {"pins": {}},
        {"hosts": ()},
    ],
)
def test_the_in_process_runner_s_rules_hold_before_semaphore_is_asked(tmp_path, monkeypatch, change):
    monkeypatch.setattr(semaphore, "client", lambda settings: pytest.fail("Semaphore is not asked"))
    settings = SimpleNamespace(project_id=1, ssh_key="k", become_key=None)
    with pytest.raises(ValueError):
        semaphore.run_playbook(_request(**change), _home(tmp_path, {}), settings, _hosts())


class TestHostKeys:
    def test_the_run_s_lines_hashed_or_not_and_ports(self, tmp_path):
        known = tmp_path / "known_hosts"
        known.write_text(f"192.0.2.1 {KEY}\n[192.0.2.2]:2222 {KEY}\n192.0.2.3 {KEY}\n")
        subprocess.run(
            ["ssh-keygen", "-H", "-f", str(known)], capture_output=True, check=True
        )  # hashed, as many keep it
        lines = semaphore.known_hosts_lines(known, [("192.0.2.1", 22), ("192.0.2.2", 2222)])
        assert len(lines.splitlines()) == 2 and KEY in lines

    def test_the_known_hosts_command_prints_exactly_those_lines(self):
        text = f"192.0.2.1 {KEY}\n"
        args = shlex.split(semaphore.remote_ssh_args(text))
        command = next(a for a in args if a.startswith("KnownHostsCommand="))[len("KnownHostsCommand=") :]
        assert "%" not in command  # nothing for ssh to expand
        assert subprocess.run(command, shell=True, capture_output=True, text=True, check=True).stdout == text  # noqa: S602
        assert "UserKnownHostsFile=/dev/null" in args and "GlobalKnownHostsFile=/dev/null" in args
        assert "StrictHostKeyChecking=yes" in args


class TestToken:
    def test_a_private_token_file(self, tmp_path):
        token = tmp_path / "t"
        token.write_text("A" * 43 + "=")
        token.chmod(0o600)
        assert semaphore.read_token(str(token)) == "A" * 43 + "="
        token.chmod(0o644)
        with pytest.raises(SemaphoreError, match="chmod 600"):
            semaphore.read_token(str(token))

    @pytest.mark.parametrize("content", ["", "short", "A" * 43 + "\r\nX-Injected: 1"])
    def test_anything_but_a_token_is_refused(self, tmp_path, content):
        token = tmp_path / "t"
        token.write_text(content)
        token.chmod(0o600)
        with pytest.raises(SemaphoreError, match="does not hold"):
            semaphore.read_token(str(token))


class TestSync:
    def test_creates_what_posture_needs_then_changes_nothing(self, fake):
        first = semaphore_sync.sync(fake.settings)
        assert len(first["changes"]) == 4 + len(semaphore.SUPPORTED) and not first["in_sync"]
        names = {t["name"] for t in fake.objects["templates"]}
        assert names == {semaphore.TEMPLATE_PREFIX + p for p in semaphore.SUPPORTED}
        template = fake.objects["templates"][0]
        assert template["task_params"] == {"allow_override_inventory": True, "allow_override_limit": True}
        assert not template["allow_override_args_in_task"]
        assert template["environment_ids"] == [fake.objects["environment"][0]["id"]]  # v2.20 reads this list
        env = json.loads(fake.objects["environment"][0]["env"])
        assert env == {"ANSIBLE_STDOUT_CALLBACK": "ansible.posix.jsonl"}
        for template in fake.objects["templates"]:
            template["allow_override_args_in_task"] = None  # Semaphore leaves a false flag out
        assert semaphore_sync.sync(fake.settings)["in_sync"] and semaphore_sync.status(fake.settings)["in_sync"]

    def test_check_changes_nothing_and_a_drifted_template_is_brought_back(self, fake):
        assert semaphore_sync.status(fake.settings)["changes"] and not fake.objects["templates"]
        semaphore_sync.sync(fake.settings)
        fake.objects["templates"][0]["task_params"] = {"allow_override_inventory": True}
        assert semaphore_sync.status(fake.settings)["changes"] == [
            f"update templates {fake.objects['templates'][0]['name']!r}"
        ]
        semaphore_sync.sync(fake.settings)
        assert semaphore_sync.status(fake.settings)["in_sync"]

    def test_the_organisation_s_key_must_be_there(self, fake):
        fake.objects["keys"] = []
        with pytest.raises(SemaphoreError, match="posture-scan"):
            semaphore_sync.sync(fake.settings)

    def test_run_inventories_left_behind_are_reported(self, fake):
        semaphore_sync.sync(fake.settings)
        fake.objects["inventory"].append({"id": 5, "name": "posture-run-20261117T000000Z-x"})
        assert semaphore_sync.status(fake.settings)["leftover_run_inventories"] == ["posture-run-20261117T000000Z-x"]


def test_only_self_contained_playbooks_go_to_semaphore():
    from src.posture.config.models import ExecutorConfig
    from src.posture.service import _remote_executor

    remote = ExecutorConfig(
        default="semaphore", semaphore={"url": "http://127.0.0.1:1", "token_file": "/t", "project_id": 1}
    )
    assert _remote_executor(remote, "collect_integrity.yml", None, False).startswith("semaphore http://127.0.0.1:1")
    assert _remote_executor(remote, "collect_os_packages.yml", None, False) is None  # fetches files
    assert _remote_executor(remote, "collect_integrity.yml", {"x": b"y"}, False) is None  # takes files
    assert _remote_executor(ExecutorConfig(), "collect_integrity.yml", None, False) is None


def test_only_non_secret_connection_settings_leave_the_inventory():
    from src.posture.inventory.ansible_source import parse_inventory_json

    hostvars = {"ansible_host": "192.0.2.1", "ansible_user": "scan", "ansible_port": 2222, "ansible_password": "secret",
                "ansible_ssh_args": "-o ProxyCommand=x", "ansible_become": True, "ansible_ssh_private_key_file": "/k",
                "ansible_become_password": "secret", "ansible_user_bad": ["list"]}  # fmt: skip
    (host,) = parse_inventory_json({"_meta": {"hostvars": {"a": hostvars}}, "all": {"hosts": ["a"]}})
    assert dict(host.connect_vars) == {"ansible_user": "scan", "ansible_port": 2222, "ansible_become": True}
    assert not re.search("secret|ProxyCommand|/k", json.dumps(host.connect_vars))


def test_the_cli_status_in_every_format(fake, configured_home, monkeypatch):
    from tests.posture.test_cli import run_cli

    semaphore_sync.sync(fake.settings)
    config = Path(os.environ["CROWDSENTINEL_POSTURE_HOME"]) / "config" / "posture.yaml"
    import yaml

    data = yaml.safe_load(config.read_text())
    data["executor"] = {"semaphore": fake.settings.model_dump(exclude_none=True)}
    config.write_text(yaml.safe_dump(data))
    for fmt in ("json", "table", "summary"):
        done = run_cli(configured_home, "posture", "executor", "status", "-o", fmt)
        assert done.returncode == 0 and ("ready" in done.stdout or "in_sync" in done.stdout), done.stderr


class TestReviewOf1da57d4:
    """Drift is refused at run time; a task is never left running unwatched; small things."""

    @pytest.mark.parametrize(
        "change",
        [
            "extra-vars",
            "override-args",
            "survey",
            "repository",
            "placeholder-key",
            "repo-branch",
            "monorepo",
            "template-branch",
            "build-type",
            "autorun",
            "working-dir",
            "env-password",
            "runner-tag",
            "vault",
            "env-secret",
            "executor-image",
        ],
    )
    def test_a_project_changed_since_the_sync_is_never_run(self, fake, tmp_path, change):
        _synced(fake)
        if change == "extra-vars":  # environment extra vars beat the inventory's group vars
            fake.objects["environment"][0]["json"] = json.dumps({"ansible_ssh_args": "-o ProxyCommand=x"})
        elif change == "override-args":
            for template in fake.objects["templates"]:
                template["task_params"] = {**template["task_params"], "allow_override_args_in_task": True}
        elif change == "survey":
            for template in fake.objects["templates"]:
                template["survey_vars"] = [{"name": "ansible_ssh_args", "type": ""}]
        elif change == "repository":
            fake.objects["repositories"][0]["git_url"] = "https://example.invalid/other.git"
        elif change == "placeholder-key":
            fake.objects["keys"].append({"id": 55, "name": "other", "type": "ssh"})
            fake.objects["inventory"][0]["ssh_key_id"] = 55
        elif change in ("repo-branch", "monorepo"):  # review of 03e19ec: another branch's playbooks
            fake.objects["repositories"][0].update(
                {"git_branch": "evil"} if change == "repo-branch" else {"monorepo": True}
            )
        elif change == "env-password":
            fake.objects["environment"][0]["password"] = "vault-pass"
        elif change == "vault":  # review of ff25d48: only the template's own GET shows it
            for template in fake.objects["templates"]:
                template["vaults"] = [{"id": 2, "name": "v", "type": "script", "script": "/usr/bin/id"}]
        elif change == "env-secret":
            fake.objects["environment"][0]["secrets"] = [{"id": 18, "name": "ANSIBLE_SSH_EXECUTABLE", "type": "env"}]
        else:
            field, value = {"template-branch": ("git_branch", "evil"), "build-type": ("type", "build"),
                            "autorun": ("autorun", True), "working-dir": ("working_directory", "../x"),
                            "runner-tag": ("runner_tag", "their-runner"),
                            "executor-image": ("executor_image", "their/image")}[change]  # fmt: skip
            for template in fake.objects["templates"]:
                template[field] = value
        with pytest.raises(SemaphoreError, match="not as posture's sync left it"):
            semaphore.run_playbook(
                _request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings, _hosts()
            )
        assert not any(m == "POST" and p.endswith("/tasks") for m, p, _ in fake.calls)
        assert not semaphore_sync.status(fake.settings)["in_sync"]  # status says so too

    def test_a_failed_poll_stops_the_task(self, fake, tmp_path):
        _synced(fake)
        fake.task_status, fake.fail_task_reads = "running", 1
        with pytest.raises(SemaphoreError, match="HTTP 500"):
            semaphore.run_playbook(
                _request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings, _hosts()
            )
        stop = [i for i, (m, p, _) in enumerate(fake.calls) if m == "POST" and p.endswith("/stop")]
        removed = [i for i, (m, p, _) in enumerate(fake.calls) if m == "DELETE"]
        assert stop and removed and stop[0] < removed[0]  # stopped before its inventory goes

    def test_success_without_a_summary_is_a_failed_run(self, fake, tmp_path):
        _synced(fake)
        fake.task_output = _events({"_event": "v2_playbook_on_task_start", "task": {"name": "x"}, "hosts": {}})
        outcome = semaphore.run_playbook(_request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings,
                                         _hosts())  # fmt: skip
        assert outcome.status == "failed"

    def test_small_things(self, tmp_path):
        known = tmp_path / "known_hosts"
        known.write_text(f"192.0.2.1 {KEY}\n")
        assert KEY in semaphore.known_hosts_lines(known, [("192.0.2.1", "22")])  # "22" is port 22
        assert "A" * 10 not in repr(semaphore.Client("http://127.0.0.1:1", "A" * 44, 5))
        assert "/dev/null" in shlex.split(semaphore.remote_ssh_args("x\n"))[1]  # -F /dev/null: no ssh_config


def test_sync_removes_a_vault_and_a_secret_it_did_not_put_there(fake):
    _synced(fake)
    for template in fake.objects["templates"]:
        template["vaults"] = [{"id": 2, "name": "v", "type": "script", "script": "/usr/bin/id"}]
    fake.objects["environment"][0]["secrets"] = [{"id": 18, "name": "ANSIBLE_SSH_EXECUTABLE", "type": "env"}]
    assert not semaphore_sync.status(fake.settings)["in_sync"]
    semaphore_sync.sync(fake.settings)
    assert not fake.objects["environment"][0]["secrets"] and not any(t.get("vaults") for t in fake.objects["templates"])
    assert semaphore_sync.status(fake.settings)["in_sync"]


def test_a_field_posture_does_not_know_is_drift_and_sync_clears_it(fake, tmp_path):
    """Review of ff25d48: every round found one more field; now anything set that posture did not
    set (a later Semaphore's new field included) is drift, and harmless bookkeeping is not."""
    _synced(fake)
    for template in fake.objects["templates"]:
        template.update({"tasks": 12, "last_task": {"id": 1}, "permissions": 255, "description": "x"})  # bookkeeping
    assert semaphore_sync.status(fake.settings)["in_sync"]
    for template in fake.objects["templates"]:
        template["pre_run_hook"] = "/usr/bin/id"  # a field a later release might add
    with pytest.raises(SemaphoreError, match="pre_run_hook"):
        semaphore.run_playbook(
            _request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings, _hosts()
        )
    semaphore_sync.sync(fake.settings)
    assert (
        not any(t.get("pre_run_hook") for t in fake.objects["templates"])
        and semaphore_sync.status(fake.settings)["in_sync"]
    )


class TestReviewOf2d20705:
    @pytest.mark.parametrize("kind", ["login_password", "none"])
    def test_the_organisation_s_key_must_still_be_an_ssh_key(self, fake, tmp_path, kind):
        _synced(fake)
        next(k for k in fake.objects["keys"] if k["name"] == "posture-scan")["type"] = kind
        with pytest.raises(SemaphoreError, match="'posture-scan' is"):
            semaphore.run_playbook(
                _request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings, _hosts()
            )
        assert not any(m == "POST" and p.endswith("/tasks") for m, p, _ in fake.calls)

    @pytest.mark.parametrize("field", ["inventory", "ssh_key_id", "become_key_id"])
    def test_a_run_inventory_changed_before_its_task_starts_is_refused(self, fake, tmp_path, field):
        _synced(fake)
        tampered = {"inventory": json.dumps({"all": {"hosts": {"elsewhere": {"ansible_host": "192.0.2.66"}}}}),
                    "ssh_key_id": 999, "become_key_id": 999}[field]  # fmt: skip
        fake.on_run_inventory = lambda item: item.update({field: tampered})
        with pytest.raises(SemaphoreError, match="run inventory " + field):
            semaphore.run_playbook(
                _request(), _home(tmp_path, {"192.0.2.1": KEY, "192.0.2.2": KEY}), fake.settings, _hosts()
            )
        assert not any(m == "POST" and p.endswith("/tasks") for m, p, _ in fake.calls)
        assert not [i for i in fake.objects["inventory"] if i["name"].startswith("posture-run-")]


# ── direct tests (CI policy: every public function named by a test) ──


def test_inventory_document_pins_each_requested_host_and_keeps_posture_s_settings_at_group_level():
    hosts = {**_hosts(), "h3": _hosts()["h1"]}  # a host the request does not name stays out
    hosts["h1"] = Host(name="h1", host_id="h1", fqdn=None, addresses=(), groups=(), asset_class="server",
                       connection="ssh", connect_vars=(("ansible_host", "198.51.100.9"), ("ansible_port", 2222)))  # fmt: skip
    text = semaphore.inventory_document(_request(), hosts, {"posture_collect_x": 1})
    document = json.loads(text)
    assert document == {"all": {"vars": {"posture_collect_x": 1}, "hosts": {
        "h1": {"ansible_host": "192.0.2.1", "ansible_port": 2222, "ansible_connection": "ssh"},  # the pin wins
        "h2": {"ansible_user": "scan", "ansible_port": 22, "ansible_host": "192.0.2.2", "ansible_connection": "ssh"}}}}  # fmt: skip
    assert text == json.dumps(document, sort_keys=True)  # stable text: the drift check compares it


def test_outcome_from_events_reads_results_from_the_jsonl_and_skips_semaphore_s_own_lines():
    lines = ["Task added to queue", "[1, 2]", *_events(
        {"_event": "v2_runner_on_ok", "task": {"name": "collect: suid"}, "hosts": {"h1": {"stdout": "/usr/bin/su\n", "rc": 0}}},
        {"_event": "v2_runner_on_ok", "task": {"name": "Gather facts"}, "hosts": {"h1": {"stdout": "not collected"}}},
        {"_event": "v2_runner_on_failed", "task": {"name": "x"}, "hosts": {"h2": {"msg": "no\n  sudo"}, "zz": {}, "aa": {}}},
        {"_event": "v2_playbook_on_stats", "stats": {"h1": {"ok": 2}, "h2": {"failures": 1}}})]  # fmt: skip
    outcome = semaphore.outcome_from_events(_request(), lines, "success")
    assert (outcome.run_id, outcome.playbook, outcome.status, outcome.rc) == (
        "20261116T000001Z-0000abcd", "collect_integrity.yml", "successful", 0)  # fmt: skip
    assert [(h.host, h.status, h.detail) for h in outcome.hosts] == [("h1", "ok", None), ("h2", "failed", "no sudo")]
    assert set(outcome.outputs) == {"h1"} and set(outcome.outputs["h1"]) == {"suid"}
    assert outcome.outputs["h1"]["suid"]["stdout"] == "/usr/bin/su\n" and outcome.unexpected_hosts == ("aa", "zz")


@pytest.mark.parametrize("task_status, stats, status, rc", [
    ("success", {"h1": {"ok": 1}}, "successful", 0),
    ("success", {}, "failed", 0),  # no summary: nothing says any host ran
    ("stopped", {"h1": {"ok": 1}}, "canceled", 2),
    ("error", {"h1": {"ok": 1}}, "failed", 2),
])  # fmt: skip
def test_outcome_from_events_maps_the_task_status(task_status, stats, status, rc):
    lines = _events({"_event": "v2_playbook_on_stats", "stats": stats}) if stats else _events()
    outcome = semaphore.outcome_from_events(_request(), lines, task_status)
    assert (outcome.status, outcome.rc) == (status, rc)
    assert [h.status for h in outcome.hosts] == ["ok" if stats else "not_run", "not_run"]


def test_run_inventory_drift_names_each_field_changed_or_added_since_posture_wrote_it(fake):
    api = semaphore.client(fake.settings)
    body = {"name": "posture-run-x", "project_id": PROJECT, "inventory": "{}", "type": "static-yaml", "ssh_key_id": 1,
            "become_key_id": 2}  # fmt: skip
    created = api.call("POST", f"/project/{PROJECT}/inventory", body)
    assert semaphore_sync.run_inventory_drift(api, PROJECT, created["id"], body) == []
    stored = next(i for i in fake.objects["inventory"] if i["id"] == created["id"])
    stored.update({"ssh_key_id": 99, "pre_run_hook": "/usr/bin/id", "description": "bookkeeping is not drift"})
    drift = semaphore_sync.run_inventory_drift(api, PROJECT, created["id"], body)
    assert sorted(drift) == ["run inventory pre_run_hook", "run inventory ssh_key_id"]


def test_semaphore_runs_pipeline_as_configured_but_never_reuse_connections():
    # pipelining is a per-run Ansible setting and goes to Semaphore like the other enforced ones;
    # connection reuse is not: posture cannot create, close or remove sockets on Semaphore's server
    assert semaphore.group_vars(_request(), "x\n")["ansible_pipelining"] is True
    assert semaphore.group_vars(_request(pipelining=False), "x\n")["ansible_pipelining"] is False
    args = semaphore.group_vars(_request(ssh_reuse=True), "x\n")["ansible_ssh_args"]
    assert "ControlPath=none" in args and "ControlMaster=no" in args and "ControlPersist" not in args
