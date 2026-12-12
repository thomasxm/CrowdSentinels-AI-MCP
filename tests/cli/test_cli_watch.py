"""`crowdsentinel watch` / `crowdsentinel posture watch` (src/shared/watch.py): which lines, colours, options."""

from src.cli.main import _build_parser
from src.shared import watch

CALL = "2026-12-08 21:19:08 | INFO     | crowdsentinel-posture.toolcalls | >>> tool=posture_runs caller=- args={'limit': 100}"
OK = "2026-12-08 21:19:08 | INFO     | crowdsentinel-posture.toolcalls | <<< tool=posture_runs status=ok elapsed_ms=64 result_bytes=3"
ERROR = "2026-12-08 21:19:09 | INFO     | crowdsentinel.toolcalls | <<< tool=threat_hunt_search status=error elapsed_ms=5 err=boom"
EXCHANGE = "2026-12-08 21:19:08 | INFO | crowdsentinel.transport | MCP exchange: http=POST path=/mcp/ tool=x bytes=10"
CLIENT = "2026-12-08 21:19:08 | INFO | crowdsentinel.clients | >>> CALL: threat_hunt_search | index=x"


def test_only_the_servers_tool_call_lines_are_shown():
    assert [bool(watch.CALL.search(line)) for line in (CALL, OK, ERROR, EXCHANGE, CLIENT)] == [
        True, True, True, False, False]  # fmt: skip


def test_lines_are_painted_as_posture_mcp_sh_paints_them():
    assert watch.paint(CALL).startswith("\x1b[2m2026-12-08 21:19:08\x1b[0m")
    assert "\x1b[36m>>>\x1b[0m tool=\x1b[1mposture_runs\x1b[0m" in watch.paint(CALL)
    assert "\x1b[32m<<<\x1b[0m tool=\x1b[1mposture_runs\x1b[0m \x1b[32mstatus=ok\x1b[0m" in watch.paint(OK)
    assert (
        "\x1b[31m<<<\x1b[0m tool=\x1b[1mthreat_hunt_search\x1b[0m \x1b[31mstatus=error elapsed_ms=5 err=boom\x1b[0m"
        in watch.paint(ERROR)
    )


def test_last_calls_reads_only_the_last_tool_lines(tmp_path):
    log = tmp_path / "mcp-server.log"
    log.write_text("\n".join([CALL, EXCHANGE, OK, CLIENT, ERROR]) + "\n", encoding="utf-8")
    assert watch.last_calls(log, 2) == [OK, ERROR]
    assert watch.last_calls(log, 0) == []
    assert watch.last_calls(tmp_path / "not-there.log", 5) == []


def test_both_commands_take_last_and_log(tmp_path):
    parser = _build_parser()
    ir = parser.parse_args(["watch", "--last", "3", "--log", str(tmp_path / "a.log")])
    assert (ir.last, ir.log, ir.func.__name__) == (3, tmp_path / "a.log", "_cmd_watch")
    posture = parser.parse_args(["posture", "watch"])
    assert (posture.last, posture.log) == (watch.DEFAULT_LAST, None)
    assert posture.func.__module__ == "src.posture.cli"


def test_new_lines_follows_appends_rotation_and_holds_a_half_written_line(tmp_path):
    log = tmp_path / "mcp-server.log"
    log.write_text("old\n", encoding="utf-8")
    steps = iter([
        lambda: log.open("a").write(CALL + "\npart"),          # one whole line, one half line
        lambda: log.open("a").write("ial\n"),                  # the half line ends
        lambda: (log.unlink(), log.write_text(OK + "\n")),     # rotated: a new file
    ])  # fmt: skip
    seen, done = [], []

    def sleep(_seconds):
        step = next(steps, None)
        if step is None:
            done.append(True)
        else:
            step()

    for line in watch.new_lines(log, start_at_end=True, stop=lambda: bool(done), sleep=sleep):
        seen.append(line)
    assert seen == [CALL, "partial", OK]  # "old" was there before: not shown
