"""Phase 5 — osquery side tool: read-only SQL validator (security boundary),
IoC extraction, and the connector-doctor status matrix."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.osquery_client import OsqueryClient, validate_readonly_sql

# ---------------------------------------------------------------------------
# SQL allowlist validator — the security boundary
# ---------------------------------------------------------------------------

VALID = [
    "SELECT name, pid FROM processes",
    "select * from process_open_sockets where remote_address != ''",
    "SELECT p.name, s.remote_address FROM processes p JOIN process_open_sockets s USING (pid)",
    "SELECT * FROM processes /* inline */ WHERE name = 'evil'",
    "SELECT COUNT(*) FROM users",
    "SELECT * FROM processes;",  # single trailing semicolon ok
    "SELECT p.name, u.username FROM processes p, users u",  # comma-join, both allowlisted
]


@pytest.mark.parametrize("sql", VALID)
def test_valid_select_accepted(sql):
    assert validate_readonly_sql(sql) == sql


REJECTED = [
    ("", "empty"),
    ("   ", "empty"),
    ("SELECT * FROM processes; DROP TABLE users", "stacked"),
    ("SELECT * FROM processes; SELECT * FROM users", "stacked"),
    ("INSERT INTO users VALUES (1)", "verb"),
    ("UPDATE processes SET name='x'", "verb"),
    ("DELETE FROM users", "verb"),
    ("DROP TABLE users", "verb"),
    ("CREATE TABLE x (a int)", "verb"),
    ("ALTER TABLE users ADD c int", "verb"),
    ("ATTACH DATABASE '/etc/passwd' AS p", "verb"),
    ("PRAGMA table_info(users)", "verb"),
    ("SELECT * FROM secret_table", "allowlist"),
    ("SELECT * FROM processes UNION SELECT * FROM not_allowed", "allowlist"),
    ("SELECT load_extension('evil.so')", "from"),  # no FROM/table
    # comma-join bypass: a disallowed table hidden after a comma in the FROM list
    ("SELECT * FROM processes, secret_table", "comma-join allowlist"),
    ("SELECT * FROM processes,secret", "comma-join no space"),
    ("SELECT * FROM processes p, secret s", "comma-join aliased"),
    ("SELECT * FROM main.secret", "schema-qualified"),
    ("SELECT * FROM processes WHERE pid IN (SELECT pid FROM secret)", "subquery table"),
    # Vectors the red-team review found against the old regex validator (now sqlglot):
    (
        "SELECT '/*' AS a FROM processes ; ATTACH DATABASE '/tmp/e' AS e ; SELECT '*/' AS b FROM processes",
        "string-literal comment smuggling stacked ATTACH",
    ),
    ("SELECT writefile('/tmp/pwned','x') FROM processes", "writefile function"),
    ("SELECT readfile('/etc/shadow') AS s FROM processes", "readfile function"),
    ("SELECT load_extension('/tmp/evil.so') FROM processes", "load_extension function"),
    ("SELECT s.username FROM processes JOIN users ON 1=1, shadow s", "comma table after JOIN..ON"),
    ("SELECT x.hash FROM processes, (SELECT hash FROM shadow) x", "subquery as comma-FROM item"),
    ("SELECT * FROM processes JOIN users USING(uid), curl WHERE curl.url='x'", "fail-open trailing table"),
]


@pytest.mark.parametrize("sql,_why", REJECTED)
def test_unsafe_sql_rejected(sql, _why):
    with pytest.raises(ValueError):
        validate_readonly_sql(sql)


def test_comment_bypass_rejected():
    # A '--' line comment that tries to hide a stacked DROP: after comment-strip the
    # remaining text is a single SELECT, which is exactly the safe behaviour. But a
    # block comment splitting a stacked statement must still be caught.
    with pytest.raises(ValueError):
        validate_readonly_sql("SELECT * FROM processes /* x */ ; DROP TABLE users")
    # comment hiding a disallowed table boundary should not let a bad table through
    with pytest.raises(ValueError):
        validate_readonly_sql("SELECT * FROM /* comment */ secret_table")


def test_case_insensitive_verb_and_table():
    assert validate_readonly_sql("SeLeCt * FrOm Processes")  # table match is lowercased
    assert validate_readonly_sql("select * from LISTENING_PORTS")


# ---------------------------------------------------------------------------
# OsqueryClient mode resolution
# ---------------------------------------------------------------------------


def test_mode_unavailable_when_nothing_configured():
    with patch.dict(os.environ, {}, clear=True), patch("shutil.which", return_value=None):
        assert OsqueryClient().mode == "unavailable"


def test_mode_local_when_binary_present():
    with patch.dict(os.environ, {}, clear=True), patch("shutil.which", return_value="/usr/bin/osqueryi"):
        assert OsqueryClient().mode == "local"


def test_mode_fleet_when_env_set():
    with patch.dict(os.environ, {"OSQUERY_FLEET_URL": "https://fleet", "OSQUERY_FLEET_TOKEN": "t"}):
        assert OsqueryClient().mode == "fleet"


def test_live_query_rejects_unsafe_without_running():
    client = OsqueryClient()
    res = client.live_query("DROP TABLE users")
    assert res["success"] is False and "unsafe" in res["error"].lower()


def test_live_query_falls_back_to_local_when_fleet_unimplemented():
    # Fleet env set (mode=='fleet') but a local osqueryi exists: live_query must use the
    # local binary rather than returning "Fleet live query not implemented".
    env = {"OSQUERY_FLEET_URL": "https://fleet", "OSQUERY_FLEET_TOKEN": "t"}
    with patch.dict(os.environ, env), patch("shutil.which", return_value="/usr/bin/osqueryi"):
        client = OsqueryClient()
        assert client.mode == "fleet"  # mode property is intentionally unchanged
        with patch.object(client, "_local_query", return_value={"success": True, "data": []}) as lq:
            res = client.live_query("SELECT name FROM processes")
        lq.assert_called_once()
        assert res["success"] is True


# ---------------------------------------------------------------------------
# extract_iocs_from_osquery (RED until implemented)
# ---------------------------------------------------------------------------


def test_extract_iocs_from_osquery():
    from src.storage.models import IoCType
    from src.storage.smart_extractor import SmartExtractor

    ex = SmartExtractor()
    rows = [
        {"name": "evil.exe", "path": "C:/Temp/evil.exe", "pid": "123"},
        {"remote_address": "10.0.0.5", "remote_port": "443"},
        {"username": "attacker"},
        {"sha256": "a" * 64},
    ]
    iocs = ex.extract_iocs_from_osquery({"data": rows}, "osquery_query")
    types = {i.type for i in iocs}
    values = {i.value for i in iocs}
    assert IoCType.IP in types and "10.0.0.5" in values
    assert IoCType.USER in types and "attacker" in values
    assert IoCType.HASH in types and "a" * 64 in values


# ---------------------------------------------------------------------------
# Connector doctor — _check_osquery status matrix (RED until implemented)
# ---------------------------------------------------------------------------


def test_check_osquery_disabled_when_nothing():
    from src.config.connectors import _check_osquery

    with patch.dict(os.environ, {}, clear=True), patch("shutil.which", return_value=None):
        st = _check_osquery()
    assert st.id == "osquery" and st.status == "disabled" and st.configured is False


def test_check_osquery_available_with_local_binary():
    from src.config.connectors import _check_osquery

    with patch.dict(os.environ, {}, clear=True), patch("shutil.which", return_value="/usr/bin/osqueryi"):
        st = _check_osquery()
    assert st.status in ("available", "configured")


def test_check_osquery_configured_with_fleet():
    from src.config.connectors import _check_osquery

    with patch.dict(os.environ, {"OSQUERY_FLEET_URL": "https://fleet", "OSQUERY_FLEET_TOKEN": "t"}):
        st = _check_osquery()
    assert st.configured is True


# ---------------------------------------------------------------------------
# osquery MCP tools
# ---------------------------------------------------------------------------


from unittest.mock import MagicMock  # noqa: E402


def _register_osquery_tools():
    from src.tools.osquery_tools import OsqueryTools

    tools = OsqueryTools()
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return tools, captured


def test_osquery_tools_register():
    _, caps = _register_osquery_tools()
    for name in ("osquery_processes", "osquery_sockets", "osquery_users", "osquery_query"):
        assert name in caps, f"missing tool {name}"


def test_osquery_query_rejects_unsafe_via_tool():
    tools, caps = _register_osquery_tools()
    mock_client = MagicMock()
    mock_client.live_query.return_value = {"error": "rejected unsafe SQL: ...", "success": False}
    with patch.object(tools, "_get_client", return_value=mock_client):
        res = caps["osquery_query"](sql="DROP TABLE users")
    assert res["success"] is False


def test_osquery_processes_runs_and_captures():
    tools, caps = _register_osquery_tools()
    mock_client = MagicMock()
    mock_client.live_query.return_value = {"success": True, "data": [{"name": "evil.exe", "pid": "1"}]}
    with (
        patch.object(tools, "_get_client", return_value=mock_client),
        patch(
            "src.tools.osquery_tools.auto_capture_osquery_results", side_effect=lambda results, *a, **k: results
        ) as cap,
    ):
        res = caps["osquery_processes"](name_filter="evil")
    assert res["data"] == [{"name": "evil.exe", "pid": "1"}]
    cap.assert_called_once()
    # the fixed SQL must be a single SELECT over an allowlisted table
    assert "FROM processes" in mock_client.live_query.call_args.args[0]


# ---------------------------------------------------------------------------
# A5 — pagination so large process/socket dumps don't blow the 32KB cap
# ---------------------------------------------------------------------------


def _five_rows():
    return {"success": True, "data": [{"name": f"p{i}.exe", "pid": str(i)} for i in range(5)]}


def test_osquery_processes_paginates_and_flags_truncation():
    tools, caps = _register_osquery_tools()
    mock_client = MagicMock()
    mock_client.live_query.return_value = _five_rows()
    seen = {}

    def cap(results, *a, **k):
        seen["captured_rows"] = len(results["data"])  # IoC capture sees the FULL set
        return results

    with (
        patch.object(tools, "_get_client", return_value=mock_client),
        patch("src.tools.osquery_tools.auto_capture_osquery_results", side_effect=cap),
    ):
        page1 = caps["osquery_processes"](limit=2, offset=0)

    assert len(page1["data"]) == 2, "page must be capped to limit"
    assert page1["pagination"]["total"] == 5
    assert page1["pagination"]["truncated"] is True
    assert page1["pagination"]["next_offset"] == 2
    assert seen["captured_rows"] == 5, "IoC capture must see all matched rows, not just the page"


def test_osquery_processes_last_page_not_truncated():
    tools, caps = _register_osquery_tools()
    mock_client = MagicMock()
    mock_client.live_query.return_value = _five_rows()
    with (
        patch.object(tools, "_get_client", return_value=mock_client),
        patch("src.tools.osquery_tools.auto_capture_osquery_results", side_effect=lambda r, *a, **k: r),
    ):
        last = caps["osquery_sockets"](limit=2, offset=4)
    assert len(last["data"]) == 1
    assert last["pagination"]["truncated"] is False
    assert last["pagination"]["next_offset"] is None
