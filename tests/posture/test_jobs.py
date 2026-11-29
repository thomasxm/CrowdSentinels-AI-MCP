"""P2: scans started from MCP (src/posture/jobs.py, src/posture/tools/scan.py): prepare and its
refusals, start's re-checks, the one-use expiring token, the queue, one worker at a time, a job
running exactly its prepared hosts, cancel, and how the queue gets run (detached runner or the
worker unit). The live MCP session over stdio against three SSH hosts is in the slice's commit."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from src.posture import jobs
from src.posture.inventory.models import Host


def _host(name: str) -> Host:
    return Host(
        name=name,
        host_id=name,
        fqdn=None,
        addresses=("192.0.2.1",),
        groups=("linux",),
        asset_class="unknown",
        connection=None,
    )


class _Ctx:
    """The real ServiceContext (frozen) plus the test's handles on the stand-ins."""

    def __init__(self, inner, runnable, spawned) -> None:
        self._inner, self.runnable, self.spawned = inner, runnable, spawned

    def __getattr__(self, name):
        return getattr(self._inner, name)


@pytest.fixture
def ctx(configured_home, monkeypatch):
    """A configured home whose selection is stood in: web01 and db01 runnable, ws01 not run."""
    from src.posture.service import ServiceContext

    runnable = {"hosts": (_host("web01"), _host("db01"))}

    def plan(context, selector, layers=("os_packages",), acknowledged=frozenset()):
        selection = type(
            "Sel", (), {"result": type("R", (), {"selector": type("S", (), {"raw": selector})(), "refused": ()})()}
        )()
        return (
            selection,
            runnable["hosts"],
            [{"host": "ws01", "status": "not_run", "detail": "windows_collector_not_in_this_release"}],
        )

    monkeypatch.setattr(jobs, "_plan", plan)
    monkeypatch.setattr(
        jobs, "_data_ready", lambda context, scanners, windows=False, freebsd=False: {"ready": True, "stale": []}
    )
    spawned: list[list[str]] = []
    monkeypatch.setattr(
        jobs.subprocess, "Popen", lambda argv, **kw: spawned.append(argv) or type("P", (), {"pid": 4242})()
    )
    return _Ctx(ServiceContext.from_env(), runnable, spawned)


def _ledger(ctx) -> list[str]:
    return [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines() if line.strip()]


class TestPrepare:
    def test_prepare_lists_the_hosts_and_returns_a_one_use_token(self, ctx):
        prepared = jobs.prepare(ctx, "group:linux", "tester")
        assert [h["host"] for h in prepared["will_scan"]] == ["web01", "db01"]
        assert prepared["not_run"][0]["host"] == "ws01" and prepared["data"]["ready"]
        token_file = ctx.home.state_dir / "jobs" / "prepared" / f"{prepared['prepare_token']}.json"
        assert token_file.stat().st_mode & 0o777 == 0o600 and "scan_prepared" in _ledger(ctx)

    def test_prepare_says_when_the_scope_will_not_let_the_network_layer_run(self, ctx):
        prepared = jobs.prepare(ctx, "group:linux", "tester", layers=("os_packages", "network"))
        assert prepared["layers_not_run"] == [{"layer": "network", "reason": (
            "the scope does not allow network scanning (scope.yaml network_scanning: allowed: true)")}]  # fmt: skip
        assert jobs.prepare(ctx, "group:linux", "tester", layers=("os_packages",))["layers_not_run"] == []

    def test_all_needs_explicit_confirmation(self, ctx):
        with pytest.raises(jobs.JobError, match="confirm_all"):
            jobs.prepare(ctx, "all", "tester")
        assert jobs.prepare(ctx, "all", "tester", confirm_all=True)["prepare_token"]

    def test_no_runnable_host_gives_no_token(self, ctx):
        ctx.runnable["hosts"] = ()
        assert jobs.prepare(ctx, "group:linux", "tester")["prepare_token"] is None

    def test_unknown_scanners_are_refused(self, ctx):
        with pytest.raises(jobs.JobError, match="scanners"):
            jobs.prepare(ctx, "group:linux", "tester", ("nessus",))


class TestStart:
    def test_start_queues_the_prepared_hosts_and_starts_a_runner(self, ctx):
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        job = jobs.start(ctx, token, "tester")
        assert job["status"] == "queued" and job["hosts"] == ["db01", "web01"] and job["runner"] == "detached runner"
        assert (ctx.home.state_dir / "jobs" / "queued" / job["job_id"]).exists()
        assert ctx.spawned[-1][-3:] == ["posture", "jobs", "run-queue"]
        assert _ledger(ctx)[-1] == "scan_queued"

    def test_a_token_starts_one_scan_only(self, ctx):
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        jobs.start(ctx, token, "tester")
        with pytest.raises(jobs.JobError, match="unknown prepare token"):
            jobs.start(ctx, token, "tester")

    def test_an_expired_token_is_refused(self, ctx, monkeypatch):
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        later = ctx.now() + jobs.PREPARE_TTL + timedelta(seconds=1)
        monkeypatch.setattr(type(ctx), "now", lambda self: later, raising=False)
        with pytest.raises(jobs.JobError, match="expired"):
            jobs.start(ctx, token, "tester")

    def test_a_changed_scope_or_a_host_gone_since_prepare_is_refused(self, ctx):
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        ctx.home.scope_file.write_text(ctx.home.scope_file.read_text() + "\n# edited\n")
        with pytest.raises(jobs.JobError, match="scope changed"):
            jobs.start(ctx, token, "tester")
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        ctx.runnable["hosts"] = (_host("web01"),)
        with pytest.raises(jobs.JobError, match="no longer runnable since prepare: db01"):
            jobs.start(ctx, token, "tester")

    @pytest.mark.parametrize("token", ["", "../../etc/passwd", "x" * 32 + "/"])
    def test_malformed_tokens_and_job_ids_are_refused(self, ctx, token):
        with pytest.raises(jobs.JobError):
            jobs.start(ctx, token, "tester")
        with pytest.raises(jobs.JobError):
            jobs.status(ctx, token)

    def test_the_http_service_leaves_the_queue_to_the_worker_unit(self, ctx, write_yaml, monkeypatch):
        import yaml

        monkeypatch.setattr(jobs, "_worker_active", lambda *_unit: True)
        config = ctx.home.config_dir / "posture.yaml"
        write_yaml(
            config,
            {**yaml.safe_load(config.read_text()), "service": {"transport": "streamable-http", "host": "127.0.0.1"}},
        )
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        assert jobs.start(ctx, token, "tester")["runner"].startswith("worker unit") and ctx.spawned == []


class TestRunning:
    def test_a_broken_marker_never_blocks_the_queue(self, ctx, monkeypatch):
        queued = jobs._dir(ctx, "queued")
        (queued / "20261101T000000Z-deadbeef").touch()  # a marker without a job file
        (queued / "stray.txt").touch()  # not a job id at all
        job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")

        class Child:
            pid = 31337

            def __init__(self, argv, **kwargs):
                pass

            def wait(self):
                return 0

        monkeypatch.setattr(jobs.subprocess, "Popen", Child)
        ran = jobs.run_queue(ctx)["ran"]
        assert ran[0]["job_id"] == "20261101T000000Z-deadbeef" and "not run" in ran[0]["error"]
        assert ran[1]["job_id"] == job["job_id"] and list(queued.iterdir()) == []

    def test_a_job_still_running_from_a_dead_worker_is_not_run_twice(self, ctx, monkeypatch):
        job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
        path = ctx.home.state_dir / "jobs" / f"{job['job_id']}.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), "status": "running", "pid": 4242}))
        monkeypatch.setattr(jobs, "_is_job_process", lambda pid, job_id: True)
        monkeypatch.setattr(jobs.subprocess, "Popen", lambda *a, **k: pytest.fail("must not start it again"))
        assert jobs.run_queue(ctx)["ran"] == [{"job_id": job["job_id"], "exit": None, "detail": "running"}]

    def test_http_without_a_running_worker_falls_back_to_a_detached_runner(self, ctx, write_yaml, monkeypatch):
        import yaml

        config = ctx.home.config_dir / "posture.yaml"
        write_yaml(
            config,
            {**yaml.safe_load(config.read_text()), "service": {"transport": "streamable-http", "host": "127.0.0.1"}},
        )
        monkeypatch.setattr(jobs, "_worker_active", lambda *_unit: False)
        token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]
        assert jobs.start(ctx, token, "tester")["runner"] == "detached runner" and ctx.spawned

    def test_a_token_starts_only_for_the_caller_who_prepared_it(self, ctx):
        token = jobs.prepare(ctx, "group:linux", "alice")["prepare_token"]
        with pytest.raises(jobs.JobError, match="prepared by another caller"):
            jobs.start(ctx, token, "mallory")
        assert _ledger(ctx)[-1] == "scan_start_refused"

    def test_one_caller_cannot_take_every_pending_slot(self, ctx, monkeypatch):
        monkeypatch.setattr(jobs, "MAX_PENDING_PER_ACTOR", 2)
        jobs.prepare(ctx, "group:linux", "alice")
        jobs.prepare(ctx, "group:linux", "alice")
        with pytest.raises(jobs.JobError, match="alice has 2"):
            jobs.prepare(ctx, "group:linux", "alice")
        assert jobs.prepare(ctx, "group:linux", "bob")["prepare_token"]

    def test_a_job_scans_exactly_its_prepared_hosts_and_records_the_outcome(self, ctx, monkeypatch):
        from src.posture import scanning

        job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
        seen = {}

        def scan(
            context, selector, actor, scanners, acknowledged=frozenset(), only_hosts=None, layers=("os_packages",)
        ):
            seen.update(selector=selector, actor=actor, only=only_hosts, layers=layers, acknowledged=acknowledged)
            return {
                "results": [{"host": "web01", "status": "scanned"}],
                "refused": [],
                "ingested": {},
                "standing": {},
                "store": {},
                "warnings": [],
                "runs": [{"run_id": "r1"}],
            }

        monkeypatch.setattr(scanning, "scan", scan)
        done = jobs.run_one(ctx, job["job_id"])
        assert done["status"] == "finished" and done["result"]["runs"] == ["r1"]
        assert seen == {
            "selector": "group:linux",
            "actor": f"tester (job {job['job_id']})",
            "only": frozenset({"web01", "db01"}),
            "layers": ("os_packages",),
            "acknowledged": frozenset(),  # no IR hold acknowledged unless a person granted it
        }

    def test_a_failed_job_says_why(self, ctx, monkeypatch):
        from src.posture import scanning
        from src.posture.data.vulndb import DataError

        job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
        monkeypatch.setattr(
            scanning, "scan", lambda *a, **k: (_ for _ in ()).throw(DataError("vulnerability data is stale"))
        )
        done = jobs.run_one(ctx, job["job_id"])
        assert done["status"] == "failed" and "stale" in done["error"]

    def test_cancel_a_queued_job(self, ctx):
        job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
        cancelled = jobs.cancel(ctx, job["job_id"], "boss")
        assert cancelled["status"] == "cancelled" and cancelled["cancelled_by"] == "boss"
        assert not (ctx.home.state_dir / "jobs" / "queued" / job["job_id"]).exists()
        assert jobs.run_one(ctx, job["job_id"])["status"] == "cancelled", "a cancelled job never runs"
        assert jobs.cancel(ctx, job["job_id"], "boss")["detail"] == "already cancelled"

    def test_cancel_stops_the_whole_tree_even_a_new_session_below_it(self, ctx, monkeypatch, tmp_path):
        """ansible-runner's pexpect puts the playbook in a new session: the job's process group
        alone would leave it running. A real tree: parent -> setsid grandchild."""
        import subprocess
        import sys
        import time

        monkeypatch.undo()  # the fixture's stand-in Popen: this test needs real processes
        pid_file = tmp_path / "grandchild.pid"
        code = (
            "import subprocess, time\n"
            "g = subprocess.Popen(['sleep', '60'], start_new_session=True)\n"
            f"open({str(pid_file)!r}, 'w').write(str(g.pid))\n"
            "time.sleep(60)\n"
        )
        parent = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
        for _ in range(50):
            if pid_file.exists() and pid_file.read_text():
                break
            time.sleep(0.1)
        grandchild = int(pid_file.read_text())
        path = jobs._dir(ctx) / "20261114T000000Z-0000cafe.json"
        path.write_text(
            json.dumps(
                {
                    "job_id": "20261114T000000Z-0000cafe",
                    "status": "running",
                    "pid": parent.pid,
                    "selector": "x",
                    "actor": "t",
                }
            )
        )
        monkeypatch.setattr(jobs, "_is_job_process", lambda pid, job_id: pid == parent.pid)
        assert jobs.cancel(ctx, "20261114T000000Z-0000cafe", "boss")["status"] == "cancelled"
        parent.wait(timeout=10)
        assert not jobs._alive(grandchild), "the new-session grandchild was stopped too"

    def test_one_worker_at_a_time(self, ctx):
        import fcntl
        import os

        lock = jobs._dir(ctx) / ".worker.lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            assert jobs.run_queue(ctx)["detail"] == "another worker is running the queue"
        finally:
            os.close(fd)

    def test_the_queue_runs_each_job_in_its_own_process_and_empties(self, ctx, monkeypatch):
        job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
        children = []

        class Child:
            pid = 31337

            def __init__(self, argv, **kwargs):
                children.append((argv, kwargs.get("start_new_session")))

            def wait(self):
                return 0

        monkeypatch.setattr(jobs.subprocess, "Popen", Child)
        assert jobs.run_queue(ctx)["ran"] == [{"job_id": job["job_id"], "exit": 0}]
        assert children[0][0][-3:] == ["jobs", "run-one", job["job_id"]] and children[0][1] is True
        stuck = jobs.status(ctx, job["job_id"])
        assert stuck["status"] == "failed" and "without an outcome" in stuck["error"], "a stand-in recorded nothing"
        assert list((ctx.home.state_dir / "jobs" / "queued").iterdir()) == []


def test_the_mcp_caller_over_stdio_is_the_local_user():
    from src.posture.tools.scan import mcp_actor

    assert mcp_actor().startswith("mcp client via ")


def test_jobs_listing_and_renderers(ctx):
    from src.posture.output import render

    job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
    listing = jobs.list_jobs(ctx)
    assert listing["jobs"][0]["job_id"] == job["job_id"]
    assert job["job_id"] in render("jobs", listing, "table") and "1 recent job(s)" in render("jobs", listing, "summary")
    assert "queued" in render("job", jobs.status(ctx, job["job_id"]), "summary")
    assert "selector" in render("job", jobs.status(ctx, job["job_id"]), "table")


def test_a_reused_pid_is_never_signalled(ctx, monkeypatch):
    import os

    job = jobs.start(ctx, jobs.prepare(ctx, "group:linux", "tester")["prepare_token"], "tester")
    path = ctx.home.state_dir / "jobs" / f"{job['job_id']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "status": "running", "pid": os.getpid()}))
    killed = []
    monkeypatch.setattr(jobs.os, "killpg", lambda pid, sig: killed.append(pid))
    assert jobs.cancel(ctx, job["job_id"], "boss")["status"] == "cancelled" and killed == [], "this pid is pytest"


def test_concurrent_starts_with_one_token_queue_one_job(ctx):
    from concurrent.futures import ThreadPoolExecutor

    token = jobs.prepare(ctx, "group:linux", "tester")["prepare_token"]

    def attempt(_):
        try:
            return jobs.start(ctx, token, "tester")["job_id"]
        except jobs.JobError:
            return None

    with ThreadPoolExecutor(8) as pool:
        started = [j for j in pool.map(attempt, range(8)) if j]
    assert len(started) == 1


def test_expired_prepares_are_pruned_and_pending_ones_capped(ctx, monkeypatch):
    for _ in range(3):
        jobs.prepare(ctx, "group:linux", "tester")
    later = ctx.now() + jobs.PREPARE_TTL + timedelta(minutes=1)
    monkeypatch.setattr(type(ctx), "now", lambda self: later, raising=False)
    jobs.prepare(ctx, "group:linux", "tester")
    assert len(list((ctx.home.state_dir / "jobs" / "prepared").glob("*.json"))) == 1, "the three expired ones went"
    monkeypatch.setattr(jobs, "MAX_PENDING", 1)
    with pytest.raises(jobs.JobError, match="prepared scans are waiting"):
        jobs.prepare(ctx, "group:linux", "tester")


@pytest.mark.parametrize(
    ("kind", "result", "table", "summary"),
    [
        # a tool install's rows carry `tool` and `result`, not a scan's `host` and `status`
        (
            "tools_install",
            {
                "platform": "linux-x86_64",
                "results": [{"tool": "trivy", "version": "0.58.1", "result": "installed", "detail": "", "path": None}],
            },  # fmt: skip
            "tool trivy",
            "job j1: finished",
        ),
        (
            "bundle_build",
            {
                "bundle": "/b/x",
                "files": 83,
                "bytes": 2e8,
                "platform": "linux-x86_64",
                "python": "3.13",
                "signed": False,
            },  # fmt: skip
            "bundle",
            "Bundle built: /b/x",
        ),
        ("findings_sync", {"sent": 3}, "findings_sync", "job j1: finished"),
    ],
)
def test_every_kind_of_job_renders(kind, result, table, summary):
    from src.posture.output import render

    job = {"job_id": "j1", "kind": kind, "status": "finished", "actor": "a", "queued_at": "", "hosts": [],
           "selector": None, "result": result}  # fmt: skip
    assert table in render("job", job, "table")
    rendered = render("job", job, "summary")
    assert summary in rendered and "host(s) scanned" not in rendered
    assert " - " in render("jobs", {"jobs": [job]}, "table")


@pytest.mark.parametrize(("fresh", "scan_ready", "says"), [
    (True, True, "Vulnerability data fresh"),
    (False, True, "scans run"),
    (False, False, "scans refuse"),
])  # fmt: skip
def test_data_status_says_whether_scans_run(fresh, scan_ready, says):
    from src.posture.output import render

    rows = [{"db": "trivy", "age_hours": 3.0, "fresh": True}, {"db": "msrc", "age_hours": None, "fresh": False}]
    text = render("data", {"fresh": fresh, "scan_ready": scan_ready, "databases": rows}, "summary")
    assert says in text and ("scans refuse" in text) == (not scan_ready)
