"""Direct unit tests for the setup engine's core helpers.

Covers setup/files.py (reading regular files, diffs, setup-owned versus operator-owned files,
managed blocks), setup/steps/_common.py (backups, managed files as changes, ownership and
no-follow chmod), setup/steps/config.py (the planned posture.yaml, the managed known_hosts body
and ansible.cfg), the identity key path (setup/steps/components.py), the generation step's
convergence probe (setup/steps/generation.py), SystemLayout.python_dir (setup/layout.py) and the
lockfile generation helpers (generations.py). Everything runs on real files under tmp_path: no
network, no hosts, nothing outside the test's own directory.
"""

from __future__ import annotations

import configparser
import errno
import hashlib
import json
import os
import platform
import re
import stat
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from src.posture.config.models import PostureConfig
from src.posture.errors import ConfigError, PostureError
from src.posture.generations import (
    MAX_LOCK_BYTES,
    PIN,
    GenerationError,
    LockChoice,
    Pin,
    canonical_lock,
    generations_dir,
    load_generation_lock,
    lock_digest,
    read_pin,
    write_pin,
)
from src.posture.home import ENV_HOME, PostureHome
from src.posture.setup.answers import Answers, resolve_settings
from src.posture.setup.engine import Change, SetupContext, StepError
from src.posture.setup.files import (
    KEPT_DIGESTS,
    ManagedPlan,
    SetupState,
    UnsafeFileError,
    plan_managed,
    read_regular,
    replace_block,
    sha256,
    text_diff,
    write_managed,
)
from src.posture.setup.layout import SystemLayout
from src.posture.setup.steps._common import (
    PRIVATE_FILE,
    apply_managed,
    backup_dir,
    chmod_nofollow,
    managed_changes,
    owned_problem,
)
from src.posture.setup.steps.components import IdentitiesStep, ToolStoreStep
from src.posture.setup.steps.config import known_hosts_body, planned_config, render_ansible_cfg
from src.posture.setup.steps.generation import unconverged
from src.posture.toolstore.galaxy import collections_path_value
from src.posture.toolstore.lockfile import PLATFORMS, Lockfile, load_lockfile
from src.posture.toolstore.store import MACHINE_PLATFORMS

RUN_ID = "0123456789abcdef" * 2
ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
BEGIN, END = "# BEGIN managed block", "# END managed block"
COLLECTION = {
    "version": "1.0.0",
    "license": "GPL-3.0-or-later",
    "url": "https://galaxy.example/corp-hardening-1.0.0.tar.gz",
    "sha256": "b" * 64,
    "manifest_sha256": "c" * 64,
}
NATIVE_PLATFORM = MACHINE_PLATFORMS.get(platform.machine().lower()) if platform.system() == "Linux" else None
needs_tool_platform = pytest.mark.skipif(NATIVE_PLATFORM is None, reason="pinned tools are Linux x86_64/aarch64 only")


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _tool(tool_id: str = "scanner-a", version: str = "1.2.3", platforms: tuple[str, ...] = PLATFORMS) -> dict:
    artifact = {
        "url": f"https://downloads.example/{tool_id}/{tool_id}.tar.gz",
        "sha256": "a" * 64,
        "format": "tar.gz",
        "member": "scanner",
    }
    return {
        "version": version,
        "license": "Apache-2.0",
        "distribution": "bundled",
        "binary": "scanner",
        "provenance": {"checksums_url": f"https://downloads.example/{tool_id}/checksums.txt"},
        "artifacts": dict.fromkeys(platforms, artifact),
    }


def _lockfile(tools: dict[str, dict] | None = None, collections: dict[str, dict] | None = None) -> Lockfile:
    return Lockfile.model_validate(
        {
            "lock_version": 1,
            "tools": {"scanner-a": _tool()} if tools is None else tools,
            "collections": collections or {},
        }
    )


@pytest.fixture
def state(tmp_path: Path) -> SetupState:
    return SetupState(tmp_path / "state" / "setup-state.json", writable=True)


@pytest.fixture
def make_ctx(posture_home: Path, tmp_path: Path, now: datetime):
    """Factory for a user-mode SetupContext on `posture_home`, with a fixed clock and run id.
    `posture` is the answers file's `posture:` section; other keyword arguments are context fields."""

    def factory(*, check: bool = False, posture: dict[str, Any] | None = None, **fields: Any) -> SetupContext:
        answers = Answers.model_validate({"setup_version": 1, "posture": posture or {}})
        environ = {"HOME": str(tmp_path / "user"), ENV_HOME: str(posture_home)}
        settings = resolve_settings(answers, answers_dir=tmp_path, env=environ)
        return SetupContext(
            settings=settings,
            check=check,
            actor="tester@controller",
            run_id=RUN_ID,
            state=SetupState(settings.home.state_dir / "setup-state.json", writable=not check),
            now=lambda: now,
            **fields,
        )

    return factory


# --- setup/files.py: read_regular ---


def test_read_regular_returns_none_when_absent_and_the_bytes_of_a_regular_file(tmp_path):
    assert read_regular(tmp_path / "absent") is None
    assert read_regular(tmp_path / "no-such-dir" / "absent") is None
    path = tmp_path / "file"
    path.write_bytes(b"content\n")
    assert read_regular(path) == b"content\n"


def test_read_regular_tells_an_empty_file_from_a_missing_one(tmp_path):
    empty = tmp_path / "empty"
    empty.touch()
    assert read_regular(empty) == b""


@pytest.mark.parametrize("dangling", [False, True])
def test_read_regular_refuses_a_symlink_even_a_dangling_one(tmp_path, dangling):
    target = tmp_path / "target"
    if not dangling:
        target.write_bytes(b"not for setup")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(UnsafeFileError, match="is a symlink: setup never writes through links"):
        read_regular(link)


def test_read_regular_refuses_a_fifo(tmp_path):
    path = tmp_path / "fifo"
    os.mkfifo(path)  # opened non-blocking, so this cannot hang
    with pytest.raises(UnsafeFileError, match="is not a regular file"):
        read_regular(path)


def test_read_regular_never_returns_the_content_of_a_directory(tmp_path):
    path = tmp_path / "directory"
    path.mkdir()
    # Today os.fdopen raises IsADirectoryError before the regular-file check runs (reported).
    with pytest.raises((UnsafeFileError, IsADirectoryError)):
        read_regular(path)


def test_read_regular_checks_the_owner(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"x")
    assert read_regular(path, owner=os.geteuid()) == b"x"
    with pytest.raises(UnsafeFileError, match=f"owned by uid {os.geteuid()}, not by the posture user"):
        read_regular(path, owner=os.geteuid() + 1)


def test_read_regular_size_limit_is_inclusive(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"0123456789")
    assert read_regular(path, max_bytes=10) == b"0123456789"
    with pytest.raises(UnsafeFileError, match="larger than 9 bytes"):
        read_regular(path, max_bytes=9)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_read_regular_reraises_other_os_errors_unchanged(tmp_path):
    path = tmp_path / "unreadable"
    path.write_bytes(b"x")
    path.chmod(0)
    with pytest.raises(PermissionError):
        read_regular(path)


# --- setup/files.py: text_diff ---


def test_text_diff_is_empty_for_identical_content():
    assert text_diff(b"a\nb\n", b"a\nb\n", "file") == ""


def test_text_diff_labels_the_installed_and_setup_sides():
    diff = text_diff(b"tenant: blue\nforks: 5\n", b"tenant: red\nforks: 5\n", "posture.yaml")
    assert diff.splitlines() == [
        "--- posture.yaml (installed)",
        "+++ posture.yaml (setup)",
        "@@ -1,2 +1,2 @@",
        "-tenant: blue",
        "+tenant: red",
        " forks: 5",
    ]


def test_text_diff_from_nothing_adds_every_line():
    added = [line for line in text_diff(b"", b"one\ntwo\n", "f").splitlines() if line[:1] == "+"]
    assert added == ["+++ f (setup)", "+one", "+two"]


def test_text_diff_replaces_undecodable_bytes_instead_of_failing():
    diff = text_diff(b"\xff\xfe\n", b"ok\n", "blob")
    assert "-��\n" in diff and "+ok\n" in diff


# --- setup/files.py: SetupState.written_by_setup ---


def test_written_by_setup_is_false_without_a_state_file(tmp_path):
    state = SetupState(tmp_path / "setup-state.json", writable=False)
    assert state.written_by_setup(tmp_path / "file", sha256(b"x")) is False


def test_written_by_setup_knows_each_recorded_digest_per_path(state, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    state.record(first, sha256(b"v1"))
    state.record(first, sha256(b"v2"))
    assert state.written_by_setup(first, sha256(b"v1")) and state.written_by_setup(first, sha256(b"v2"))
    assert not state.written_by_setup(first, sha256(b"v3"))
    assert not state.written_by_setup(second, sha256(b"v1"))


def test_written_by_setup_forgets_digests_beyond_the_kept_window(state, tmp_path):
    path = tmp_path / "file"
    digests = [sha256(str(n).encode()) for n in range(KEPT_DIGESTS + 1)]
    for digest in digests:
        state.record(path, digest)
    assert not state.written_by_setup(path, digests[0])
    assert all(state.written_by_setup(path, digest) for digest in digests[1:])


def test_written_by_setup_keeps_a_rerecorded_digest_as_the_newest(state, tmp_path):
    path = tmp_path / "file"
    digests = [sha256(str(n).encode()) for n in range(KEPT_DIGESTS)]
    for digest in digests:
        state.record(path, digest)
    state.record(path, digests[0])  # moves to the end instead of being duplicated
    state.record(path, sha256(b"newest"))
    assert state.written_by_setup(path, digests[0])
    assert not state.written_by_setup(path, digests[1])


@pytest.mark.parametrize(
    "document",
    [
        "{not json",
        '["a", "list"]',
        '{"setup_state_version": 2, "managed_files": {"PATH": ["DIGEST"]}}',
        '{"setup_state_version": 1, "managed_files": ["PATH"]}',
        '{"setup_state_version": 1, "managed_files": {"PATH": "DIGEST"}}',
    ],
)
def test_written_by_setup_treats_a_foreign_or_damaged_state_as_nothing_written(tmp_path, document):
    path, digest = tmp_path / "file", sha256(b"x")
    state_file = tmp_path / "setup-state.json"
    state_file.write_text(document.replace("PATH", str(path)).replace("DIGEST", digest))
    assert SetupState(state_file, writable=False).written_by_setup(path, digest) is False


def test_written_by_setup_ignores_a_symlinked_state_file(tmp_path):
    path, digest = tmp_path / "file", sha256(b"x")
    real = tmp_path / "real-state.json"
    real.write_text(json.dumps({"setup_state_version": 1, "managed_files": {str(path): [digest]}}))
    link = tmp_path / "setup-state.json"
    link.symlink_to(real)
    assert SetupState(real, writable=False).written_by_setup(path, digest) is True
    assert SetupState(link, writable=False).written_by_setup(path, digest) is False


def test_a_check_mode_state_refuses_to_record(tmp_path):
    state = SetupState(tmp_path / "setup-state.json", writable=False)
    with pytest.raises(PostureError, match="read-only in check mode"):
        state.record(tmp_path / "file", sha256(b"x"))
    assert not (tmp_path / "setup-state.json").exists()


# --- setup/files.py: plan_managed ---


def test_plan_managed_creates_a_missing_file(state, tmp_path):
    path = tmp_path / "app.cfg"
    assert plan_managed(state, path, b"new\n") == (ManagedPlan("create", path),)


def test_plan_managed_plans_nothing_when_the_content_matches(state, tmp_path):
    path = tmp_path / "app.cfg"
    path.write_bytes(b"same\n")  # matching content is fine whoever wrote it
    assert plan_managed(state, path, b"same\n") == ()


def test_plan_managed_updates_a_file_setup_wrote(state, tmp_path):
    path = tmp_path / "app.cfg"
    path.write_bytes(b"old\n")
    state.record(path, sha256(b"old\n"))
    assert plan_managed(state, path, b"new\n") == (
        ManagedPlan("update", path, text_diff(b"old\n", b"new\n", "app.cfg")),
    )


def test_plan_managed_never_rewrites_an_operator_file(state, tmp_path):
    path, new = tmp_path / "app.cfg", tmp_path / "app.cfg.new"
    path.write_bytes(b"operator\n")
    review = ManagedPlan("review", new, text_diff(b"operator\n", b"setup\n", "app.cfg"))
    assert plan_managed(state, path, b"setup\n") == (ManagedPlan("write_new", new), review)
    new.write_bytes(b"setup\n")
    assert plan_managed(state, path, b"setup\n") == (review,)  # .new already holds setup's content
    new.write_bytes(b"stale\n")
    assert plan_managed(state, path, b"setup\n") == (ManagedPlan("write_new", new), review)


def test_plan_managed_treats_a_setup_file_edited_since_as_the_operators(state, tmp_path):
    path = tmp_path / "app.cfg"
    path.write_bytes(b"setup v1\n")
    state.record(path, sha256(b"setup v1\n"))
    path.write_bytes(b"setup v1\nlocal edit\n")
    assert [planned.action for planned in plan_managed(state, path, b"setup v2\n")] == ["write_new", "review"]


def test_plan_managed_refuses_a_symlink(state, tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"x\n")
    link = tmp_path / "app.cfg"
    link.symlink_to(target)
    with pytest.raises(UnsafeFileError, match="is a symlink"):
        plan_managed(state, link, b"y\n")


# --- setup/files.py: write_managed ---


def test_write_managed_creates_a_private_file_and_records_it(state, tmp_path):
    path, backups = tmp_path / "conf" / "app.cfg", tmp_path / "backups"
    write_managed(state, path, b"v1\n", backups)
    assert path.read_bytes() == b"v1\n" and _mode(path) == 0o600
    assert state.written_by_setup(path, sha256(b"v1\n"))
    assert not backups.exists()  # nothing to back up
    assert plan_managed(state, path, b"v1\n") == ()


def test_write_managed_backs_up_the_previous_content_first(state, tmp_path):
    path, backups = tmp_path / "app.cfg", tmp_path / "backups"
    path.write_bytes(b"v1\n")
    write_managed(state, path, b"v2\n", backups, mode=0o640)
    assert path.read_bytes() == b"v2\n" and _mode(path) == 0o640
    assert (backups / "app.cfg").read_bytes() == b"v1\n" and _mode(backups / "app.cfg") == 0o600
    assert _mode(backups) == 0o700
    assert plan_managed(state, path, b"v3\n")[0].action == "update"  # now setup's own content


def test_write_managed_refuses_a_symlink_and_records_nothing(state, tmp_path):
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep\n")
    link, backups = tmp_path / "app.cfg", tmp_path / "backups"
    link.symlink_to(victim)
    with pytest.raises(UnsafeFileError, match="is a symlink"):
        write_managed(state, link, b"replaced\n", backups)
    assert victim.read_bytes() == b"keep\n" and link.is_symlink()
    assert not state.written_by_setup(link, sha256(b"replaced\n"))
    assert not backups.exists()


def test_write_managed_with_a_check_mode_state_writes_nothing(tmp_path):
    state = SetupState(tmp_path / "setup-state.json", writable=False)
    path = tmp_path / "app.cfg"
    with pytest.raises(PostureError, match="read-only in check mode"):
        write_managed(state, path, b"x\n", tmp_path / "backups")
    assert not path.exists()


# --- setup/files.py: replace_block ---


def test_replace_block_on_empty_text_is_just_the_block():
    assert replace_block("", BEGIN, END, "a\nb") == f"{BEGIN}\na\nb\n{END}\n"


@pytest.mark.parametrize("text", ["keep", "keep\n"])
def test_replace_block_appends_on_a_new_line(text):
    assert replace_block(text, BEGIN, END, "x") == f"keep\n{BEGIN}\nx\n{END}\n"


def test_replace_block_changes_only_the_lines_between_the_markers():
    text = f"before\r\n{BEGIN}\nold 1\nold 2\n{END}\nafter"
    assert replace_block(text, BEGIN, END, "new") == f"before\r\n{BEGIN}\nnew\n{END}\nafter"


def test_replace_block_finds_markers_with_crlf_endings():
    text = f"x\r\n{BEGIN}\r\nold\r\n{END}\r\ny\r\n"
    assert replace_block(text, BEGIN, END, "new") == f"x\r\n{BEGIN}\nnew\n{END}\ny\r\n"


def test_replace_block_with_an_empty_body_keeps_the_markers_and_is_idempotent():
    once = replace_block("top\n", BEGIN, END, "")
    assert once == f"top\n{BEGIN}\n{END}\n"
    assert replace_block(once, BEGIN, END, "") == once


def test_replace_block_only_counts_whole_marker_lines():
    text = f"  {BEGIN}\n"  # indented: an operator's line, not the marker
    assert replace_block(text, BEGIN, END, "x") == text + f"{BEGIN}\nx\n{END}\n"


@pytest.mark.parametrize(
    "text",
    [
        f"{BEGIN}\n{BEGIN}\n{END}\n",
        f"{BEGIN}\n{END}\n{END}\n",
        f"{END}\n{BEGIN}\n",
        f"{BEGIN}\nno end\n",
        f"no begin\n{END}\n",
    ],
)
def test_replace_block_refuses_damaged_markers(text):
    with pytest.raises(UnsafeFileError, match="managed block markers are damaged"):
        replace_block(text, BEGIN, END, "x")


# --- setup/steps/_common.py ---


def test_backup_dir_is_named_after_the_run_time_and_id(make_ctx):
    ctx = make_ctx()
    assert backup_dir(ctx) == ctx.home.state_dir / "backups" / "20260601T120000Z-01234567"


def test_managed_changes_creates_a_missing_file_with_its_content(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    (change,) = managed_changes(ctx, path, b"v1\n", "app config")
    assert change == Change("create", str(path), "app config")
    assert change.payload == b"v1\n" and change.diff is None and not change.manual


def test_managed_changes_updates_setup_content_with_a_diff(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    write_managed(ctx.state, path, b"v1\n", backup_dir(ctx))
    (change,) = managed_changes(ctx, path, b"v2\n", "app config")
    assert (change.action, change.target, change.detail) == ("update", str(path), "app config")
    assert change.diff == text_diff(b"v1\n", b"v2\n", "app.cfg") and change.payload == b"v2\n"


def test_managed_changes_turns_an_operator_edit_into_a_manual_review(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    path.parent.mkdir(mode=0o700)
    path.write_bytes(b"operator\n")
    write_new, review = managed_changes(ctx, path, b"setup\n", "app config")
    assert (write_new.action, write_new.target, write_new.manual) == ("write_new", f"{path}.new", False)
    assert write_new.payload == b"setup\n"
    assert (review.action, review.target, review.manual, review.payload) == ("review", f"{path}.new", True, None)
    assert review.detail == (
        "app.cfg has local edits, so setup left it alone: merge app.cfg.new into it (see the diff), "
        "then delete app.cfg.new"
    )
    assert review.diff == text_diff(b"operator\n", b"setup\n", "app.cfg")


def test_managed_changes_is_empty_once_converged(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    apply_managed(ctx, managed_changes(ctx, path, b"v1\n", "app config"))
    assert managed_changes(ctx, path, b"v1\n", "app config") == ()


def test_apply_managed_creates_a_private_setup_owned_file(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    apply_managed(ctx, managed_changes(ctx, path, b"v1\n", "app config"))
    assert path.read_bytes() == b"v1\n" and _mode(path) == PRIVATE_FILE
    assert ctx.state.written_by_setup(path, sha256(b"v1\n"))


def test_apply_managed_update_keeps_a_backup_in_the_run_backup_dir(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    apply_managed(ctx, managed_changes(ctx, path, b"v1\n", "app config"))
    apply_managed(ctx, managed_changes(ctx, path, b"v2\n", "app config"), mode=0o644)
    assert path.read_bytes() == b"v2\n" and _mode(path) == 0o644
    assert (backup_dir(ctx) / "app.cfg").read_bytes() == b"v1\n"


def test_apply_managed_leaves_an_operator_file_and_writes_the_new_one(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    path.parent.mkdir(mode=0o700)
    path.write_bytes(b"operator\n")
    apply_managed(ctx, managed_changes(ctx, path, b"setup\n", "app config"))
    new = path.with_name("app.cfg.new")
    assert path.read_bytes() == b"operator\n"
    assert new.read_bytes() == b"setup\n" and _mode(new) == PRIVATE_FILE
    assert not ctx.state.written_by_setup(new, sha256(b"setup\n"))  # the .new file is not adopted
    assert not backup_dir(ctx).exists()
    assert [(c.action, c.manual) for c in managed_changes(ctx, path, b"setup\n", "app config")] == [("review", True)]


def test_apply_managed_skips_changes_without_a_payload_or_with_other_actions(make_ctx):
    ctx = make_ctx()
    path = ctx.home.config_dir / "app.cfg"
    apply_managed(
        ctx,
        (
            Change("review", str(path), "merge it", manual=True),
            Change("chmod", str(path), "not a managed-file action", payload=b"ignored\n"),
        ),
    )
    assert not path.exists() and not ctx.home.state_dir.exists()


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_owned_problem_accepts_our_own_entries(tmp_path, kind):
    path = tmp_path / kind
    path.mkdir() if kind == "directory" else path.touch()
    assert owned_problem(path, os.lstat(path)) is None


def test_owned_problem_reports_a_symlink_from_lstat(tmp_path):
    target = tmp_path / "target"
    target.touch()
    link = tmp_path / "link"
    link.symlink_to(target)
    assert (
        owned_problem(link, os.lstat(link)) == f"{link} is a symlink: setup never follows links inside the posture home"
    )
    assert owned_problem(link, os.stat(link)) is None  # callers must pass lstat results


def _with_uid(info: os.stat_result, uid: int) -> os.stat_result:
    fields = list(info[:10])
    fields[stat.ST_UID] = uid
    return os.stat_result(fields)


def test_owned_problem_reports_a_foreign_owner(tmp_path):
    path = tmp_path / "file"
    path.touch()
    foreign = _with_uid(os.lstat(path), os.geteuid() + 1)
    assert owned_problem(path, foreign) == f"{path} is owned by uid {os.geteuid() + 1}, not by the posture user"


def test_owned_problem_reports_the_link_before_the_owner(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "anything")
    assert "is a symlink" in owned_problem(link, _with_uid(os.lstat(link), os.geteuid() + 1))


def test_chmod_nofollow_sets_the_mode_of_a_file_and_a_directory(tmp_path):
    path, directory = tmp_path / "file", tmp_path / "dir"
    path.touch()
    path.chmod(0o644)
    directory.mkdir()
    directory.chmod(0o755)
    chmod_nofollow(path, 0o600)
    chmod_nofollow(directory, 0o700)
    assert _mode(path) == 0o600 and _mode(directory) == 0o700


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_chmod_nofollow_never_changes_a_link_target(tmp_path, kind):
    target = tmp_path / "target"
    target.mkdir() if kind == "directory" else target.touch()
    target.chmod(0o755)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError) as caught:
        chmod_nofollow(link, 0o600)
    assert caught.value.errno in {errno.ELOOP, errno.ENOTDIR}  # O_NOFOLLOW (with O_DIRECTORY: ENOTDIR)
    assert _mode(target) == 0o755


def test_chmod_nofollow_raises_for_a_missing_path(tmp_path):
    with pytest.raises(FileNotFoundError):
        chmod_nofollow(tmp_path / "absent", 0o600)


def test_chmod_nofollow_refuses_a_file_another_user_owns(tmp_path, monkeypatch):
    path = tmp_path / "file"
    path.touch()
    path.chmod(0o644)
    owner = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: owner + 1)  # the posture user is someone else
    with pytest.raises(StepError, match=f"owned by uid {owner}, not by the posture user"):
        chmod_nofollow(path, 0o600)
    monkeypatch.undo()
    assert _mode(path) == 0o644


# --- setup/steps/config.py: planned_config ---


def test_planned_config_without_posture_yaml_is_the_defaults(make_ctx):
    assert planned_config(make_ctx()) == PostureConfig()


def test_planned_config_outside_check_mode_is_the_installed_file(make_ctx, write_yaml):
    ctx = make_ctx(posture={"remediation_enabled": True})  # ConfigStep has already applied answers
    write_yaml(ctx.home.posture_file, {"config_version": 1, "tenant": "blue"})
    config = planned_config(ctx)
    assert config.tenant == "blue" and config.remediation.enabled is False


def test_planned_config_in_check_mode_applies_the_answers_without_writing(make_ctx):
    ctx = make_ctx(check=True, posture={"remediation_enabled": True})
    assert planned_config(ctx).remediation.enabled is True
    assert not ctx.home.posture_file.exists()


def test_planned_config_in_check_mode_keeps_installed_values_the_answers_leave_out(make_ctx, write_yaml):
    ctx = make_ctx(check=True, posture={"remediation_enabled": True})
    write_yaml(ctx.home.posture_file, {"config_version": 1, "tenant": "blue"})
    before = ctx.home.posture_file.read_bytes()
    config = planned_config(ctx)
    assert (config.tenant, config.remediation.enabled) == ("blue", True)
    assert ctx.home.posture_file.read_bytes() == before


def test_planned_config_in_check_mode_reads_the_file_when_answers_match_it(make_ctx, write_yaml):
    ctx = make_ctx(check=True, posture={"remediation_enabled": True})
    write_yaml(ctx.home.posture_file, {"config_version": 1, "tenant": "blue", "remediation": {"enabled": True}})
    config = planned_config(ctx)
    assert (config.tenant, config.remediation.enabled) == ("blue", True)


@pytest.mark.parametrize(
    ("check", "message"), [(False, "posture.yaml"), (True, "setup never rewrites an invalid file: fix it first")]
)
def test_planned_config_refuses_an_invalid_posture_yaml(make_ctx, write_yaml, check, message):
    ctx = make_ctx(check=check)
    write_yaml(ctx.home.posture_file, {"config_version": 1, "not_a_section": True})
    with pytest.raises(StepError, match=re.escape(message)):
        planned_config(ctx)


def test_planned_config_in_check_mode_refuses_answers_that_make_it_invalid(make_ctx):
    ctx = make_ctx(check=True)
    bad = replace(ctx, settings=replace(ctx.settings, config_overrides=((("tenant",), "Not A Tenant!"),)))
    with pytest.raises(StepError, match="the answers give an invalid posture.yaml"):
        planned_config(bad)


# --- setup/steps/config.py: known_hosts_body ---


def _known_hosts_ctx(make_ctx, source: str, path: Path) -> SetupContext:
    key = "host_ca_pubkey_file" if source == "host_ca" else "file"
    return make_ctx(posture={"ssh": {"known_hosts": {"source": source, key: str(path)}}})


def test_known_hosts_body_is_none_without_a_source(make_ctx):
    assert known_hosts_body(make_ctx()) is None


def test_known_hosts_body_normalises_file_entries(make_ctx, tmp_path):
    source = tmp_path / "org_known_hosts"
    source.write_text(
        "# organisation host keys\n"
        "\n"
        f"web01.corp.example,192.0.2.10 {ED25519} web01 trailing comment\n"
        f"  db01.corp.example\t{ED25519}  \n"
        f"@cert-authority *.corp.example {ED25519} corp-ca\n"
        f"@revoked old01.corp.example {ED25519}\n"
    )
    assert known_hosts_body(_known_hosts_ctx(make_ctx, "file", source)) == "\n".join(
        [
            f"# from {source}",
            f"web01.corp.example,192.0.2.10 {ED25519}",
            f"db01.corp.example {ED25519}",
            f"@cert-authority *.corp.example {ED25519}",
            f"@revoked old01.corp.example {ED25519}",
        ]
    )


def test_known_hosts_body_of_a_file_with_only_comments_is_the_header(make_ctx, tmp_path):
    source = tmp_path / "org_known_hosts"
    source.write_text("# nothing trusted yet\n\n")
    assert known_hosts_body(_known_hosts_ctx(make_ctx, "file", source)) == f"# from {source}"


def test_known_hosts_body_turns_a_host_ca_into_one_cert_authority_line(make_ctx, tmp_path):
    ca = tmp_path / "host_ca.pub"
    ca.write_text(f"# corp host CA\n{ED25519} corp-host-ca\n")
    assert known_hosts_body(_known_hosts_ctx(make_ctx, "host_ca", ca)) == (
        f"# host CA from {ca}\n@cert-authority * {ED25519}"
    )


@pytest.mark.parametrize("content", ["# no key\n", f"{ED25519} first\n{ED25519} second\n"])
def test_known_hosts_body_wants_exactly_one_host_ca_key(make_ctx, tmp_path, content):
    ca = tmp_path / "host_ca.pub"
    ca.write_text(content)
    with pytest.raises(StepError, match="expected exactly one public key \\(the host CA\\)"):
        known_hosts_body(_known_hosts_ctx(make_ctx, "host_ca", ca))


def test_known_hosts_body_refuses_a_host_ca_that_is_not_a_key(make_ctx, tmp_path):
    ca = tmp_path / "host_ca.pub"
    ca.write_text("ssh-ed25519 not*base64*secret\n")
    with pytest.raises(StepError, match="line 1: key data is not base64") as caught:
        known_hosts_body(_known_hosts_ctx(make_ctx, "host_ca", ca))
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("web02.corp.example ssh-dss AAAAB3NzaC1kc3M=", "line 3: not a supported SSH public key"),
        ("web02.corp.example ssh-ed25519 not*base64*secret", "line 3: key data is not base64"),
        ("web02.corp.example ssh-ed25519", "line 3: not a known_hosts entry (hosts, key type, key)"),
        ("@revoked ssh-ed25519 AAAA", "line 3: not a known_hosts entry (hosts, key type, key)"),
        (f"web02.corp.example\x1b[31msecret {ED25519}", "line 3: characters a known_hosts entry never has"),
        (f"web02.corp.example\x0csecret {ED25519}", "line 3: characters a known_hosts entry never has"),
        (f"web02.corp.example\x7fsecret {ED25519}", "line 3: characters a known_hosts entry never has"),
    ],
)
def test_known_hosts_body_names_the_bad_line_without_echoing_it(make_ctx, tmp_path, line, message):
    source = tmp_path / "org_known_hosts"
    source.write_text(f"# keys\nweb01.corp.example {ED25519}\n{line}\n")
    with pytest.raises(StepError, match=re.escape(message)) as caught:
        known_hosts_body(_known_hosts_ctx(make_ctx, "file", source))
    assert "secret" not in str(caught.value)


def test_known_hosts_body_refuses_a_file_that_is_not_utf8(make_ctx, tmp_path):
    source = tmp_path / "org_known_hosts"
    source.write_bytes(b"web01.corp.example \xff\xfe\n")
    with pytest.raises(StepError, match="not UTF-8 text"):
        known_hosts_body(_known_hosts_ctx(make_ctx, "file", source))


@pytest.mark.parametrize("name", ["known\nhosts", "known\x7fhosts"])
def test_known_hosts_body_refuses_control_characters_in_the_source_path(make_ctx, tmp_path, name):
    with pytest.raises(StepError, match="the known_hosts source path contains control characters"):
        known_hosts_body(_known_hosts_ctx(make_ctx, "file", tmp_path / name))


def test_known_hosts_body_reports_a_missing_source_file(make_ctx, tmp_path):
    with pytest.raises(ConfigError, match="file not found"):
        known_hosts_body(_known_hosts_ctx(make_ctx, "file", tmp_path / "absent"))


def test_known_hosts_body_uses_the_signed_copy_over_the_file(make_ctx, tmp_path):
    source = tmp_path / "org_known_hosts"
    source.write_text(f"changed.corp.example {ED25519}\n")  # edited after it was signed
    ctx = _known_hosts_ctx(make_ctx, "file", source)
    signed = replace(
        ctx, settings=replace(ctx.settings, pinned=((source, f"web01.corp.example {ED25519}\n".encode()),))
    )
    assert known_hosts_body(signed) == f"# from {source}\nweb01.corp.example {ED25519}"


# --- setup/steps/config.py: render_ansible_cfg ---


def test_render_ansible_cfg_with_the_default_config(make_ctx):
    ctx = make_ctx()
    text = render_ansible_cfg(ctx).decode()
    lines = text.splitlines()
    assert text.endswith("\n") and all(line.startswith("# ") for line in lines[:3])
    assert lines[3:] == [
        "[defaults]",
        "host_key_checking = True",
        "retry_files_enabled = False",
        "nocolor = True",
        f"local_tmp = {ctx.home.root / 'ansible' / 'tmp'}",
        f"collections_path = {collections_path_value(ctx.home)}",
        "forks = 10",
    ]
    parsed = configparser.ConfigParser(interpolation=None)
    parsed.read_string(text)
    assert parsed["defaults"]["host_key_checking"] == "True" and parsed["defaults"]["forks"] == "10", "measured default"


def test_render_ansible_cfg_sets_forks_from_posture_yaml(make_ctx, write_yaml):
    ctx = make_ctx()
    write_yaml(ctx.home.posture_file, {"config_version": 1, "executor": {"ansible_runner": {"forks": 7}}})
    assert render_ansible_cfg(ctx).decode().splitlines()[-1] == "forks = 7"
    assert render_ansible_cfg(ctx) == render_ansible_cfg(ctx)  # deterministic: no spurious rewrites


def test_render_ansible_cfg_refuses_an_invalid_posture_yaml(make_ctx, write_yaml):
    ctx = make_ctx()
    write_yaml(ctx.home.posture_file, {"config_version": 1, "executor": {"ansible_runner": {"forks": 0}}})
    with pytest.raises(ConfigError, match="forks"):
        render_ansible_cfg(ctx)


# --- setup/steps/components.py: IdentitiesStep.key_path ---


def test_key_path_names_an_ed25519_key_in_the_posture_ssh_dir(make_ctx):
    ctx = make_ctx()
    step = IdentitiesStep()
    assert step.key_path(ctx, "scan-linux") == ctx.home.root / "ssh" / "id_ed25519_scan-linux"
    assert step.key_path(ctx, "patch-linux") == ctx.home.root / "ssh" / "id_ed25519_patch-linux"
    assert step.key_path(ctx, "scan-linux").parent == ctx.home.known_hosts.parent


# --- setup/steps/generation.py: unconverged ---


@needs_tool_platform
def test_unconverged_lists_missing_tools_and_collections(make_ctx):
    ctx = make_ctx(lock=_lockfile(collections={"corp_ns.hardening": COLLECTION}))
    assert unconverged(ctx) == ["install_tool scanner-a", "install_collection corp_ns.hardening"]


def test_unconverged_is_empty_when_the_lockfile_pins_nothing(make_ctx):
    assert unconverged(make_ctx(lock=_lockfile(tools={}))) == []


@needs_tool_platform
def test_unconverged_ignores_tools_not_built_for_this_controller(make_ctx):
    other = next(name for name in PLATFORMS if name != NATIVE_PLATFORM)
    assert unconverged(make_ctx(lock=_lockfile(tools={"scanner-a": _tool(platforms=(other,))}))) == []


@needs_tool_platform
def test_unconverged_probes_the_runs_lockfile_not_the_releases(make_ctx):
    pinned = _lockfile(tools={"scanner-b": _tool("scanner-b")})
    choice = LockChoice(pinned, lock_digest(pinned), None)
    assert unconverged(make_ctx(lock=_lockfile(), lock_choice=choice)) == ["install_tool scanner-b"]


def test_unconverged_leaves_out_a_step_that_does_not_apply(make_ctx, monkeypatch):
    monkeypatch.setattr(ToolStoreStep, "skip_reason", lambda self, ctx: "not a Linux controller")
    ctx = make_ctx(lock=_lockfile(collections={"corp_ns.hardening": COLLECTION}))
    assert unconverged(ctx) == ["install_collection corp_ns.hardening"]


def test_unconverged_ignores_manual_changes(make_ctx, monkeypatch):
    monkeypatch.setattr(ToolStoreStep, "skip_reason", lambda self, ctx: None)
    planned = (Change("install_tool", "scanner-a"), Change("bring_your_own", "scanner-b", manual=True))
    monkeypatch.setattr(ToolStoreStep, "plan", lambda self, ctx: planned)
    assert unconverged(make_ctx(lock=_lockfile(tools={}))) == ["install_tool scanner-a"]


# --- setup/layout.py: SystemLayout.python_dir ---


def test_python_dir_sits_under_the_install_prefix(tmp_path):
    assert SystemLayout().python_dir == Path("/opt/crowdsentinel/posture/python")
    layout = SystemLayout(prefix=tmp_path / "opt")
    assert layout.python_dir == tmp_path / "opt" / "python"
    assert layout.python_dir.parent == layout.prefix and layout.python_dir != layout.venv


# --- generations.py ---


def _pin(generation: int = 1, digest: str = "a" * 64, actor: str = "alice@corp", hours: int = 0) -> Pin:
    when = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc) + timedelta(hours=hours)
    return Pin(generation=generation, lockfile_sha256=digest, pinned_at=when, actor=actor)


def _store_lock(home: PostureHome, content: bytes) -> Path:
    directory = generations_dir(home)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"lock-{hashlib.sha256(content).hexdigest()}.json"
    path.write_bytes(content)
    return path


def test_same_target_compares_the_generation_and_lockfile_only():
    pin = _pin()
    assert pin.same_target(_pin(actor="bob@corp", hours=5))
    assert not pin.same_target(None)
    assert not pin.same_target(_pin(generation=2))
    assert not pin.same_target(_pin(digest="b" * 64))


def test_canonical_lock_is_compact_sorted_json_ending_in_one_newline():
    lock = _lockfile(collections={"corp_ns.hardening": COLLECTION})
    raw = canonical_lock(lock)
    assert raw.endswith(b"}\n") and raw.count(b"\n") == 1
    assert json.loads(raw) == lock.model_dump(mode="json")
    assert raw == json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode() + b"\n"
    assert hashlib.sha256(raw).hexdigest() == lock_digest(lock)


def test_canonical_lock_ignores_key_order_and_round_trips():
    lock = _lockfile()
    data = lock.model_dump(mode="json")
    reordered = {key: data[key] for key in reversed(list(data))}
    reordered["tools"]["scanner-a"] = dict(reversed(list(data["tools"]["scanner-a"].items())))
    assert canonical_lock(Lockfile.model_validate(reordered)) == canonical_lock(lock)
    assert load_lockfile(text=canonical_lock(lock).decode()) == lock


def test_canonical_lock_changes_with_any_pinned_value():
    assert canonical_lock(_lockfile()) != canonical_lock(_lockfile(tools={"scanner-a": _tool(version="1.2.4")}))


def test_load_generation_lock_returns_the_stored_lockfile(posture_home):
    home, lock = PostureHome(posture_home), _lockfile()
    _store_lock(home, canonical_lock(lock))
    assert load_generation_lock(home, lock_digest(lock)) == lock


def test_load_generation_lock_reports_a_missing_copy(posture_home):
    with pytest.raises(GenerationError, match="is missing: that generation can no longer be re-applied"):
        load_generation_lock(PostureHome(posture_home), "d" * 64)


def test_load_generation_lock_refuses_a_copy_that_does_not_match_its_digest(posture_home):
    home, lock = PostureHome(posture_home), _lockfile()
    path = _store_lock(home, canonical_lock(lock))
    path.write_bytes(canonical_lock(_lockfile(tools={"scanner-a": _tool(version="9.9.9")})))
    with pytest.raises(GenerationError, match="does not match its digest: refusing to use it"):
        load_generation_lock(home, lock_digest(lock))


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"{}\n", "invalid lockfile"),
        (b"lock_version: [\n", "cannot read lockfile"),
        (b"\xff\xfe\n", "can't decode"),
    ],
)
def test_load_generation_lock_refuses_content_that_is_not_a_lockfile(posture_home, content, message):
    home = PostureHome(posture_home)
    path = _store_lock(home, content)  # named after its own digest, so only the parse can fail
    with pytest.raises(GenerationError, match=re.escape(message)) as caught:
        load_generation_lock(home, hashlib.sha256(content).hexdigest())
    assert str(caught.value).startswith(f"{path}: ")


def test_load_generation_lock_refuses_an_oversized_copy(posture_home):
    home = PostureHome(posture_home)
    content = b" " * (MAX_LOCK_BYTES + 1)
    _store_lock(home, content)
    with pytest.raises(GenerationError, match=f"unreadable .*larger than {MAX_LOCK_BYTES} bytes"):
        load_generation_lock(home, hashlib.sha256(content).hexdigest())


def test_load_generation_lock_refuses_a_symlinked_copy(posture_home, tmp_path):
    home, lock = PostureHome(posture_home), _lockfile()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_bytes(canonical_lock(lock))
    generations_dir(home).mkdir(parents=True)
    (generations_dir(home) / f"lock-{lock_digest(lock)}.json").symlink_to(elsewhere)
    with pytest.raises(GenerationError, match="unreadable .*is a symlink"):
        load_generation_lock(home, lock_digest(lock))


def test_write_pin_stores_a_private_pin_that_read_pin_returns(posture_home):
    home = PostureHome(posture_home)
    write_pin(home, _pin())
    path = generations_dir(home) / PIN
    assert read_pin(home) == _pin()
    assert _mode(path) == 0o600 and _mode(generations_dir(home)) == 0o700
    assert json.loads(path.read_text())["lockfile_sha256"] == "a" * 64
    write_pin(home, _pin(generation=3, digest="e" * 64))
    assert read_pin(home) == _pin(generation=3, digest="e" * 64)


def test_write_pin_none_removes_the_pin_and_tolerates_none_there(posture_home):
    home = PostureHome(posture_home)
    write_pin(home, None)  # fresh home: no generations directory yet
    assert read_pin(home) is None and not generations_dir(home).exists()
    write_pin(home, _pin())
    write_pin(home, None)
    assert read_pin(home) is None and not (generations_dir(home) / PIN).exists()


def test_write_pin_never_writes_through_a_symlink(posture_home, tmp_path):
    home = PostureHome(posture_home)
    victim = tmp_path / "victim.json"
    victim.write_text("keep")
    generations_dir(home).mkdir(parents=True)
    link = generations_dir(home) / PIN
    link.symlink_to(victim)
    with pytest.raises(UnsafeFileError, match="is a symlink"):
        write_pin(home, _pin())
    assert victim.read_text() == "keep"
    write_pin(home, None)  # removes the link itself, never its target
    assert not os.path.lexists(link) and victim.read_text() == "keep"


# --- regressions found while writing these tests (fixed) ---


def test_a_directory_is_not_a_regular_file_and_leaks_no_descriptor(tmp_path):
    import os

    from src.posture.setup.files import UnsafeFileError

    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        with pytest.raises(UnsafeFileError, match="is not a regular file"):
            read_regular(tmp_path)
    assert len(os.listdir("/proc/self/fd")) == before


def test_text_diff_keeps_lines_apart_without_a_final_newline():
    diff = text_diff(b"tenant: blue", b"tenant: red\n", "posture.yaml").splitlines()
    assert "-tenant: blue" in diff and "+tenant: red" in diff
    assert diff[-1] == "\\ final newline added by setup"
    only_newline = text_diff(b"x\n", b"x", "f").splitlines()
    assert only_newline == ["--- f (installed)", "+++ f (setup)", "\\ final newline removed by setup"]


def test_a_known_hosts_comment_may_hold_utf8_but_never_control_characters(make_ctx, tmp_path):
    source = tmp_path / "org_known_hosts"
    source.write_text(f"web01.corp.example {ED25519} Zoë's laptop\n", encoding="utf-8")
    body = known_hosts_body(_known_hosts_ctx(make_ctx, "file", source))
    assert "web01.corp.example ssh-ed25519" in body and "Zoë" not in body, "the comment is dropped"
    source.write_text(f"wéb01.corp.example {ED25519}\n", encoding="utf-8")
    with pytest.raises(StepError, match="characters a known_hosts entry never has"):
        known_hosts_body(_known_hosts_ctx(make_ctx, "file", source))
