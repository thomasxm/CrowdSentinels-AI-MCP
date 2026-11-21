"""The posture activity index: run windows from the ledger (src/posture/store/activity.py)."""

from __future__ import annotations

import sys

import pytest

from src.posture.store import activity

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")


def _entry(action, subject, ts, **detail):
    return {"action": action, "subject": subject, "ts": ts, "actor": "operator@ctl", "sha256": f"{action}-{subject}",
            "detail": detail}  # fmt: skip


ENTRIES = (
    _entry(
        "run_started", "r1", "2026-11-17T20:00:00Z", playbook="check_access_posix.yml", identity="scan", hosts=["web01"]
    ),
    _entry("findings_ingested", "x", "2026-11-17T20:00:05Z"),
    _entry("run_finished", "r1", "2026-11-17T20:00:09Z", status="successful"),
    _entry("network_scan_started", "n1", "2026-11-17T20:01:00Z", targets=["192.0.2.10"]),
    _entry("network_scan_finished", "n1", "2026-11-17T20:02:00Z", status="failed"),
    _entry(
        "run_started", "r2", "2026-11-17T20:03:00Z", playbook="collect_integrity.yml", hosts=["db01"]
    ),  # still running
)


def test_a_window_per_finished_run_or_scan():
    found = activity.windows(ENTRIES, 0, "blue1")
    assert [w["posture"]["activity"]["id"] for w in found] == ["r1", "n1"]
    run, scan = found
    assert (run["event"]["start"], run["event"]["end"], run["event"]["outcome"]) == (
        "2026-11-17T20:00:00Z", "2026-11-17T20:00:09Z", "success")  # fmt: skip
    assert run["related"] == {"hosts": ["web01"]} and run["labels"] == {"tenant": "blue1"}
    assert scan["related"] == {"ip": ["192.0.2.10"]} and scan["event"]["outcome"] == "failure"


def test_only_windows_finished_after_the_cursor():
    assert [w["posture"]["activity"]["id"] for w in activity.windows(ENTRIES, 3, "t")] == ["n1"]


def test_sync_sends_new_windows_once_and_restarts_on_a_rewritten_ledger(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from src.posture.store import client as client_module
    from src.posture.store import sync as sync_module

    sent: list[str] = []
    monkeypatch.setattr(activity, "read_entries", lambda path: ENTRIES)
    monkeypatch.setattr(client_module.EsClient, "from_config", classmethod(lambda cls, config, key: object()))
    monkeypatch.setattr(client_module, "read_api_key", lambda path: "key")
    monkeypatch.setattr(
        sync_module,
        "_bulk",
        lambda client, stream, batch: (
            sent.extend(d[2]["posture"]["activity"]["id"] for d in batch) or [b[0] for b in batch],
            [],
        ),
    )
    home = SimpleNamespace(state_dir=tmp_path, ledger_file=tmp_path / "ledger.jsonl")
    config = SimpleNamespace(index_prefix="crowdsentinel-posture", api_key_file="/k")
    first = activity.sync_activity(home, config, "default")
    assert first["stream"] == "crowdsentinel-posture-activity-default" and sent == ["r1", "n1"]
    assert activity.sync_activity(home, config, "default")["sent"] == 0  # nothing new
    (tmp_path / "activity-sync.json").write_text('{"index": 6, "sha256": "not-this-ledger"}')
    assert activity.sync_activity(home, config, "default")["sent"] == 2  # resent; Elasticsearch refuses duplicates


def test_malformed_detail_is_ignored_and_hosts_are_lowercase():
    entries = (_entry("run_started", "r9", "2026-11-17T20:00:00Z", hosts="WEB01"),
               _entry("run_finished", "r9", "2026-11-17T20:00:01Z", status="successful"),
               _entry("run_started", "r8", "2026-11-17T20:00:00Z", hosts=["WEB01", 5]),
               _entry("run_finished", "r8", "2026-11-17T20:00:01Z", status="successful"))  # fmt: skip
    found = {w["posture"]["activity"]["id"]: w for w in activity.windows(entries, 0, "t")}
    assert "related" not in found["r9"] and found["r8"]["related"] == {"hosts": ["web01"]}


def test_a_window_elasticsearch_keeps_refusing_is_skipped_counted(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from src.posture.store import client as client_module
    from src.posture.store import sync as sync_module

    monkeypatch.setattr(activity, "read_entries", lambda path: ENTRIES)
    monkeypatch.setattr(client_module.EsClient, "from_config", classmethod(lambda cls, config, key: object()))
    monkeypatch.setattr(client_module, "read_api_key", lambda path: "key")
    monkeypatch.setattr(sync_module, "_bulk", lambda client, stream, batch: ([], ["mapper_parsing_exception: refused"]))
    home = SimpleNamespace(state_dir=tmp_path, ledger_file=tmp_path / "ledger.jsonl")
    config = SimpleNamespace(index_prefix="p", api_key_file="/k")
    results = [activity.sync_activity(home, config, "t") for _ in range(activity.MAX_ATTEMPTS)]
    assert [r["skipped"] for r in results] == [0] * (activity.MAX_ATTEMPTS - 1) + [2]
    assert activity.sync_activity(home, config, "t")["pending"] == 0  # moved past, never stuck


# ── direct tests (CI policy: every public function named by a test) ──


def test_activity_stream_is_the_tenant_s_stream_the_writer_role_and_reader_pattern_cover():
    from fnmatch import fnmatchcase

    from src.posture.config.models import ElasticsearchStoreConfig
    from src.posture.store import assets

    config = ElasticsearchStoreConfig(index_prefix="corp-posture")
    stream = activity.activity_stream(config, "blue1")
    assert stream == "corp-posture-activity-blue1" == assets.activity_stream(config, "blue1")
    assert stream in assets.writer_role(config, "blue1")["indices"][0]["names"]
    assert fnmatchcase(stream, assets.activity_pattern(config))
