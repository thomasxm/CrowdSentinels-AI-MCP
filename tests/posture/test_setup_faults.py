"""Setup fault scenarios 4 and 11 against the real CLI in a child process.

- Scenario 4: the child is SIGKILLed at the exact moment setup is about to rename a fully written
  temp file over one of its files (config, state, ansible.cfg, known_hosts, the home marker, a
  generation record). The next run must converge, leave no temp file behind, and every YAML/JSON
  file setup owns must parse. Collection installs and downloads are killed in the E2E run, with
  the real network.
- Scenario 11: while setup runs, every process in its tree is sampled from /proc; neither the
  sampled command lines nor the report, the log, the ledger or the setup state may contain any
  secret (a canary in `<home>/secrets`, and the private keys setup generates).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from src.posture.setup.files import is_ledger_temp, is_setup_temp

REPO_ROOT = Path(__file__).resolve().parents[2]
SKIP = ("--skip-steps", "tool_store,collections")  # no network here; the E2E run covers both
KILL_AT = """
import os, signal, sys
target, _, nth = sys.argv.pop(1).partition("#")
seen = [0]
real_replace = os.replace
def replace(src, dst, *args, **kwargs):
    if os.path.basename(str(dst)).startswith(target) and str(src).endswith((".part", ".tmp")):
        seen[0] += 1
        if seen[0] == int(nth or 1):
            os.kill(os.getpid(), signal.SIGKILL)  # the temp file is complete, the rename never happens
    return real_replace(src, dst, *args, **kwargs)
os.replace = replace
sys.argv = ["crowdsentinel", *sys.argv[1:]]
from src.cli.main import main
main()
"""
CLI = "import sys; sys.argv = ['crowdsentinel', *sys.argv[1:]]; from src.cli.main import main; main()"


@pytest.fixture
def controller(tmp_path, write_yaml, make_scope):
    (tmp_path / "user").mkdir()
    scope = write_yaml(tmp_path / "op" / "scope.yaml", make_scope(datetime.now(timezone.utc)))
    answers = write_yaml(
        tmp_path / "op" / "setup.answers.yaml",
        {"setup_version": 1, "posture": {"scope_file": str(scope), "mcp_clients": ["none"]}},
    )
    env = {**os.environ, "HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}

    class Controller:
        home = tmp_path / "ph"
        args = ("posture", "setup", "--non-interactive", "--answers", str(answers), "--json", *SKIP)

        def popen(self, script: str, *extra: str, path_prefix: str | None = None) -> subprocess.Popen:
            environ = {**env, "PATH": f"{path_prefix}:{env['PATH']}"} if path_prefix else env
            return subprocess.Popen(
                [sys.executable, "-c", script, *extra, *self.args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=environ,
                cwd=REPO_ROOT,
            )

        def run(self) -> tuple[int, dict]:
            process = self.popen(CLI)
            out, err = process.communicate(timeout=300)
            assert out, err
            return process.returncode, json.loads(out)

    return Controller()


def _owned_files(home: Path) -> list[Path]:
    skipped = {"tool-store", "runs", "collections"}
    found = []
    for directory, dirnames, filenames in os.walk(home):
        dirnames[:] = [d for d in dirnames if d not in skipped]
        found += [Path(directory) / name for name in filenames]
    return found


@pytest.mark.parametrize(
    "target",
    [
        "posture.yaml",
        "scope.yaml",
        "setup-state.json",
        "ansible.cfg",
        ".posture-home",
        "ledger.jsonl.head#1",  # the anchor written before the first entry
        "ledger.jsonl.head#2",  # the first entry is written, its anchor never is
    ],
)
def test_sigkill_before_a_rename_then_rerun_converges_cleanly(controller, target):
    killed = controller.popen(KILL_AT, target)
    killed.communicate(timeout=300)
    assert killed.returncode == -9, f"setup never renamed onto {target}"
    leftovers = [p for p in _owned_files(controller.home) if is_setup_temp(p.name) or is_ledger_temp(p.name)]
    assert leftovers, "the kill left the temp file behind (otherwise this test proves nothing)"
    code, report = controller.run()
    assert code == 0, json.dumps(report, indent=1)
    dirs = next(step for step in report["steps"] if step["id"] == "dirs")
    assert any(change["action"] == "remove_temp" for change in dirs["changes"]), dirs
    files = _owned_files(controller.home)
    assert not [p for p in files if p.name.endswith((".part", ".tmp"))]
    for path in files:
        if path.suffix in {".yaml", ".yml"}:
            yaml.safe_load(path.read_text())
        elif path.suffix in {".json", ".jsonl"} and path.stat().st_size:
            for line in path.read_text().splitlines() if path.suffix == ".jsonl" else [path.read_text()]:
                json.loads(line)
    code, again = controller.run()
    assert code == 0 and again["changed"] == 0, json.dumps(again, indent=1)


class _ProcessSampler(threading.Thread):
    """Reads /proc/<pid>/cmdline of a process and all its descendants until stopped."""

    def __init__(self, root: int) -> None:
        super().__init__(daemon=True)
        self.root, self.seen, self.samples = root, set(), 0
        self._stop_flag = threading.Event()

    def _tree(self) -> set[int]:
        children: dict[int, list[int]] = {}
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    stat_fields = Path(f"/proc/{entry}/stat").read_text().rsplit(")", 1)[1].split()
                except OSError:
                    continue
                children.setdefault(int(stat_fields[1]), []).append(int(entry))
        tree, queue = set(), [self.root]
        while queue:
            pid = queue.pop()
            tree.add(pid)
            queue += children.get(pid, [])
        return tree

    def run(self) -> None:
        while not self._stop_flag.is_set():
            for pid in self._tree():
                try:
                    self.seen.add(
                        Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
                    )
                except OSError:
                    continue
            self.samples += 1
            time.sleep(0.002)

    def stop(self) -> None:
        self._stop_flag.set()
        self.join(timeout=5)


def _argv_shims(directory: Path, log: Path, names: tuple[str, ...]) -> None:
    """Shims that log their exact argv, then exec the real program: every child setup starts
    through PATH is recorded, however briefly it runs."""
    directory.mkdir()
    for name in names:
        real = shutil.which(name)
        if real is None:
            continue
        shim = directory / name
        shim.write_text(f'#!/bin/sh\nprintf "%s\\0" "$0" "$@" >> {log}\nprintf "\\n" >> {log}\nexec {real} "$@"\n')
        shim.chmod(0o755)


@pytest.mark.skipif(not Path("/proc/self/cmdline").exists(), reason="needs /proc")
def test_no_secret_reaches_process_arguments_logs_or_reports(controller, tmp_path):
    canary = "CANARY-" + os.urandom(12).hex()
    secrets_dir = controller.home / "secrets"
    secrets_dir.mkdir(parents=True, mode=0o700)
    controller.home.chmod(0o700)
    secret = secrets_dir / "es-writer.key"
    secret.write_text(canary + "\n")
    secret.chmod(0o640)  # setup tightens it to 0600, so it does look at this file
    argv_log = tmp_path / "argv.log"
    _argv_shims(tmp_path / "shims", argv_log, ("ssh-keygen", "ssh", "ansible-galaxy", "uv", "git", "claude"))
    process = controller.popen(CLI, path_prefix=str(tmp_path / "shims"))
    sampler = _ProcessSampler(process.pid)
    sampler.start()
    out, err = process.communicate(timeout=300)
    sampler.stop()
    assert process.returncode == 0, out + err
    assert sampler.samples > 5 and any("posture setup" in line for line in sampler.seen)
    children = argv_log.read_text()
    assert "ssh-keygen" in children, "setup's children were recorded"
    keys = [p for p in (controller.home / "ssh").iterdir() if not p.name.endswith(".pub")]
    assert keys
    secrets = [canary] + [
        line for key in keys for line in key.read_text().splitlines() if line and not line.startswith("-----")
    ]
    report = json.loads(out)
    places = {
        "the main process's arguments": "\n".join(sampler.seen),
        "child process arguments": children,
        "report": out + err,
        "log": Path(report["log"]).read_text(),
        "ledger": (controller.home / "state" / "ledger.jsonl").read_text(),
        "setup state": (controller.home / "state" / "setup-state.json").read_text(),
    }
    for where, text in places.items():
        leaked = [s[:12] for s in secrets if s in text]
        assert not leaked, f"secret material in {where}: {leaked}"
    assert oct(secret.stat().st_mode & 0o777) == "0o600"


def test_temp_cleanup_waits_for_a_live_writer_holding_the_ledger_lock(controller):
    """A scope import in progress holds the ledger lock while its temp file exists: the dirs step
    sees the temp file but removes it only once it holds that lock, by which time it is gone."""
    from src.posture.home import PostureHome
    from src.posture.ledger import locked_ledger
    from src.posture.setup.answers import resolve_settings
    from src.posture.setup.engine import SetupContext
    from src.posture.setup.steps.system import Dirs

    code, _ = controller.run()
    assert code == 0
    home = PostureHome(controller.home)
    temp = home.config_dir / ".scope.yaml.ab12cd34.tmp"
    holding, release = threading.Event(), threading.Event()
    events: list[str] = []

    def writer() -> None:
        with locked_ledger(home.ledger_file):
            temp.write_text("version: 1\n")
            holding.set()
            release.wait(5)
            os.replace(temp, home.config_dir / "scope-live.yaml")
            events.append("writer renamed")

    thread = threading.Thread(target=writer)
    thread.start()
    assert holding.wait(5)
    settings = resolve_settings(
        None, env={"HOME": str(controller.home.parent / "user"), "CROWDSENTINEL_POSTURE_HOME": str(home.root)}
    )
    ctx = SetupContext.create(settings, check=False, actor="t")
    changes = Dirs().plan(ctx)
    assert [c.target for c in changes if c.action == "remove_temp"] == [str(temp)]
    threading.Timer(0.3, release.set).start()
    Dirs().apply(ctx, changes)  # blocks on the ledger lock until the writer is done
    events.append("cleanup done")
    thread.join(5)
    assert events == ["writer renamed", "cleanup done"]
    assert (home.config_dir / "scope-live.yaml").read_text() == "version: 1\n"
