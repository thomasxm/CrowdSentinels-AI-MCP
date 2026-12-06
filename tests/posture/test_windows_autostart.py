"""The Windows autostart check: Windows' own rules for what a command line runs, security
descriptors read into who may change what, the task cache, and the judge on collections shaped as
collect_windows_autostart.yml and collect_windows_files.yml send them (descriptors as Windows writes
them for System32, C:\\, Program Files and a service key)."""

from __future__ import annotations

import base64
import json
import re
import struct
import uuid
from pathlib import Path

import pytest
import yaml

from src.posture.scanners import windows_acl as acl
from src.posture.scanners import windows_autostart as judge
from src.posture.scanners import windows_commands as wc
from src.posture.scanners import windows_entries as we
from src.posture.scanners import windows_taskcache as cache

PLAYBOOKS = Path(__file__).resolve().parents[2] / "src" / "posture" / "ansible" / "playbooks"
ENV = {"SystemRoot": "C:\\Windows", "windir": "C:\\Windows", "ProgramFiles": "C:\\Program Files",
       "ProgramData": "C:\\ProgramData", "SystemDrive": "C:",
       "Path": "%SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\"}  # fmt: skip
TI = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"  # TrustedInstaller
SYS_FILE = f"O:{TI}G:{TI}D:PAI(A;;FA;;;{TI})(A;;0x1200a9;;;BA)(A;;0x1200a9;;;SY)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;AC)"
SYS_DIR = (f"O:{TI}G:{TI}D:PAI(A;OICIIO;GA;;;CO)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;BA)"
           f"(A;;0x1301bf;;;BA)(A;OICIIO;GXGR;;;BU)(A;;0x1200a9;;;BU)(A;CIIO;GA;;;{TI})(A;;FA;;;{TI})")  # fmt: skip
ROOT = "O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;CI;LC;;;BU)(A;CIIO;DC;;;BU)(A;OICIIO;GA;;;CO)"
USERS_MODIFY = "O:BAD:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;0x1301bf;;;BU)"
SERVICE_KEY = (
    "O:SYG:SYD:AI(A;ID;KR;;;BU)(A;CIIOID;GR;;;BU)(A;ID;KA;;;BA)(A;CIIOID;GA;;;BA)(A;ID;KA;;;SY)(A;CIIOID;GA;;;SY)"
)
SERVICE_SD = ("D:(A;;CCLCSWLOCRRC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)"
              "(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)")  # fmt: skip
ADMINS = ["S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-512"]


def _collection(entries: list[dict], **more) -> str:
    doc = {"v": 1, "user": "HOST\\posture", "user_sid": "S-1-5-21-1-2-3-1001", "domain_sid": "S-1-5-21-1-2-3",
           "elevated": False, "admins": ADMINS, "env": ENV, "entries": entries, "cut": False, "unread": [],
           "unsigned": [], "gaps": [], "user_gaps": []}  # fmt: skip
    return json.dumps({**doc, **more})


def _signed(sd: str = SYS_FILE, **more) -> dict:
    return {"e": "f", "sd": sd, "s": "Valid", "os": True, **more}


def _judged(entries: list[dict], files: dict[str, dict], **more) -> tuple[list[dict], list[str], list[str]]:
    """(findings, gaps, paths asked): every path asked and not given is missing, in a System32-like folder."""
    collected = we.parse(_collection(entries, **more))
    asked, cut = judge.plan(collected)
    folders = {"c:\\": ROOT, "c:\\windows": SYS_DIR, "c:\\windows\\system32": SYS_DIR, "c:\\program files": SYS_DIR}
    given = {k.lower(): v for k, v in files.items()}
    answer = []
    for path in asked:
        if path.lower() in given:
            answer.append({"p": path, **given[path.lower()]})
        elif path.lower() in folders:
            answer.append({"p": path, "e": "d", "sd": folders[path.lower()]})
        else:
            answer.append({"p": path, "e": "n", "up": "C:\\Windows", "sd": SYS_DIR})
    parsed = judge.parse_files(json.dumps({"v": 1, "files": answer}), collected.domain_sid)
    found, gaps, denied = judge.judge("h1", collected, parsed, cut)
    return found, gaps + [f"denied: {d}" for d in denied], asked


def _rules(found: list[dict]) -> set[tuple[str, str]]:
    return {(f["rule"]["id"], f["rule"]["severity"]) for f in found}


class TestCommands:
    def test_an_unquoted_path_with_blanks_is_tried_at_each_blank_shortest_first(self):
        found = wc.runs("C:\\Program Files\\My App\\svc.exe -k x", ENV)
        assert found.files[0] == ("C:\\Program.exe", "C:\\Program Files\\My.exe", "C:\\Program Files\\My App\\svc.exe")

    def test_a_quoted_path_is_the_program(self):
        assert wc.runs('"C:\\Program Files\\App\\svc.exe" -k', ENV).files == (("C:\\Program Files\\App\\svc.exe",),)

    def test_environment_names_and_driver_forms_are_windows_own(self):
        assert wc.runs("%SystemRoot%\\system32\\svchost.exe -k netsvcs", ENV).files[0] == (
            "C:\\Windows\\system32\\svchost.exe",
        )
        assert wc.windows_path("\\SystemRoot\\System32\\drivers\\x.sys", ENV) == "C:\\Windows\\System32\\drivers\\x.sys"
        assert wc.windows_path("System32\\drivers\\y.sys", ENV) == "C:\\Windows\\System32\\drivers\\y.sys"
        assert wc.windows_path("\\??\\C:\\a\\..\\b.sys", ENV) == "C:\\b.sys"

    def test_a_bare_name_follows_the_system_folders_then_the_machine_path(self):
        (program, script) = wc.runs("powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\x\\up.ps1", ENV).files
        assert program[:2] == ("C:\\Windows\\System32\\powershell.exe", "C:\\Windows\\powershell.exe")
        assert "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" in program
        assert len({p.lower() for p in program}) == len(program), "folders differing only in case are one"
        assert script == ("C:\\x\\up.ps1",)

    @pytest.mark.parametrize(
        ("command", "note"),
        [("powershell -enc SQBFAFgA", "encoded"), ("powershell -w hidden -c iex x", "command line"),  # pragma: allowlist secret
         ("pwsh -EncodedCommand AA==", "encoded"), ("mshta http://x/a.hta", "URL"),
         ("regsvr32 /s /n /u /i:http://x/a.sct scrobj.dll", "URL"), ("rundll32 javascript:x", "command line")],
    )  # fmt: skip
    def test_code_given_on_the_command_line_is_said(self, command, note):
        assert any(note in n for n in wc.runs(command, ENV).notes)

    def test_an_option_where_a_program_belongs_names_no_program(self):
        """Seen live: Active Setup StubPath `/UserInstall` on a stock Server 2022."""
        found = wc.runs("/UserInstall", ENV)
        assert found.files == () and found.notes == ("it names no program",)

    def test_cmd_runs_each_of_its_commands(self):
        files = wc.runs('cmd.exe /c "C:\\Users\\Public\\a.bat && whoami"', ENV).files
        assert ("C:\\Users\\Public\\a.bat",) in files
        assert any(f[-1].lower().endswith("whoami.exe") for f in files)

    def test_interpreters_and_loaders_name_the_file_they_are_given(self):
        assert ("C:\\ProgramData\\v.vbs",) in wc.runs("wscript.exe //B C:\\ProgramData\\v.vbs", ENV).files
        assert ("C:\\x\\y.dll",) in wc.runs("rundll32.exe C:\\x\\y.dll,Run", ENV).files
        options = wc.runs("%windir%\\system32\\rundll32.exe /d srrstr.dll,ExecuteScheduledSPPCreation", ENV).files
        assert options[1][0] == "C:\\Windows\\System32\\srrstr.dll", "an option is never the library"
        assert wc.runs("rundll32.exe -sta {00000000-0000-0000-0000-000000000000}", ENV).notes
        assert ("C:\\Scripts\\up.ps1",) in wc.runs("powershell.exe -File up.ps1", ENV, "C:\\Scripts").files
        assert any("relative" in n for n in wc.runs("powershell.exe -File up.ps1", ENV).notes)

    @pytest.mark.parametrize(
        ("text", "words"),
        [('a "b c" d', ["a", "b c", "d"]), ('d\\"e', ['d"e']), ('"f\\\\" g', ["f\\", "g"]), ('""', [""]),
         ('a\\\\\\"b', ['a\\"b']), ("a\\b", ["a\\b"])],
    )  # fmt: skip
    def test_arguments_are_split_as_commandlinetoargvw_splits_them(self, text, words):
        assert wc.split_args(text) == words


class TestDescriptors:
    def test_a_system_file_and_folder_give_no_one_but_administrators_write(self):
        for sddl, wanted in ((SYS_FILE, acl.FILE_WRITE), (SYS_DIR, acl.FOLDER_ADD_FILE), (SERVICE_KEY, acl.KEY_WRITE),
                             (SERVICE_SD, acl.SERVICE_CHANGE)):  # fmt: skip
            assert acl.writers(acl.parse(sddl), wanted, frozenset(ADMINS)) == [], sddl

    def test_the_drive_root_lets_users_make_folders_not_files(self):
        root = acl.parse(ROOT)
        assert acl.writers(root, acl.FOLDER_ADD_FOLDER, frozenset()) == ["S-1-5-32-545"]
        assert acl.writers(root, acl.FOLDER_ADD_FILE, frozenset()) == [], "the file right is inherit-only (IO)"

    def test_deny_null_dacl_owner_and_accounts(self):
        assert acl.writers(acl.parse("D:(D;;FA;;;WD)(A;;FA;;;BU)"), acl.FILE_WRITE, frozenset()) == []
        assert acl.writers(acl.parse("D:NO_ACCESS_CONTROL"), acl.FILE_WRITE, frozenset()) == ["S-1-1-0"]
        assert acl.writers(acl.parse("O:S-1-5-21-1-2-3-1005D:(A;;FR;;;BA)"), acl.FILE_WRITE, frozenset(ADMINS)) == [
            "S-1-5-21-1-2-3-1005"
        ], "an owner may rewrite the DACL"
        user = "D:(A;;FA;;;S-1-5-21-1-2-3-1005)"
        assert acl.writers(acl.parse(user), acl.FILE_WRITE, frozenset(ADMINS)) == ["S-1-5-21-1-2-3-1005"]
        assert acl.writers(acl.parse(user), acl.FILE_WRITE, frozenset(ADMINS), but="S-1-5-21-1-2-3-1005") == []
        assert acl.writers(acl.parse(user), acl.FILE_WRITE, None) == [], "admins unknown: only broad groups"
        assert (
            acl.writers(
                acl.parse("D:(A;;FA;;;DU)"),
                acl.FILE_WRITE,
                frozenset(),
            )
            == []
        ), "no domain: not placed"
        assert acl.writers(acl.parse("D:(A;;FA;;;DU)", "S-1-5-21-1-2-3"), acl.FILE_WRITE, frozenset()) == [
            "S-1-5-21-1-2-3-513"
        ]

    @pytest.mark.parametrize("sddl", [None, "", "x" * (acl.MAX_SDDL + 1), "O:BA", "D:(A;;ZZ;;;BU)", "D:(A;;FA;;;??)"])
    def test_a_descriptor_posture_cannot_read_grants_nothing(self, sddl):
        assert acl.writers(acl.parse(sddl), acl.FILE_WRITE, frozenset()) == []


def _text(value: str) -> bytes:
    data = value.encode("utf-16-le")
    return struct.pack("<I", len(data)) + data


class TestTaskCache:
    def test_programs_and_handlers_are_read(self):
        clsid = uuid.UUID("{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}")
        blob = (struct.pack("<H", 3) + _text("LocalSystem")
                + struct.pack("<H", 0x6666) + _text("") + _text("C:\\x\\a.exe") + _text("-q") + _text("C:\\x") + b"\0\0"
                + struct.pack("<H", 0x7777) + _text("") + clsid.bytes_le + _text(""))  # fmt: skip
        principal, actions = cache.actions(base64.b64encode(blob).decode())
        assert principal == "LocalSystem"
        assert actions[0] == cache.Action(program="C:\\x\\a.exe", arguments="-q", folder="C:\\x")
        assert actions[1].handler == "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}"

    @pytest.mark.parametrize(
        "blob",
        [b"", struct.pack("<H", 9), struct.pack("<H", 3) + _text("x") + struct.pack("<H", 0x8888) + _text(""),
         struct.pack("<H", 3) + _text("x") + struct.pack("<H", 0x6666) + struct.pack("<I", 999), b"\xff" * 3],
    )  # fmt: skip
    def test_a_value_posture_cannot_read_is_none(self, blob):
        assert cache.actions(base64.b64encode(blob).decode()) is None
        assert cache.actions("not base64!") is None


class TestJudge:
    def test_a_clean_system_service_gives_nothing(self):
        entry = {"m": "service", "k": "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Spooler",
                 "n": "Spooler", "c": "%SystemRoot%\\System32\\spoolsv.exe", "t": 16, "s": 2, "u": "LocalSystem",
                 "kd": SERVICE_KEY, "sd": SERVICE_SD}  # fmt: skip
        found, gaps, _ = _judged([entry], {"C:\\Windows\\System32\\spoolsv.exe": _signed()})
        assert found == [] and gaps == []

    def test_an_unquoted_path_through_folders_only_administrators_change_gives_nothing(self):
        entry = {"m": "service", "k": "K", "n": "App", "c": "C:\\Program Files\\My App\\svc.exe", "t": 16, "s": 2}
        found, _, asked = _judged([entry], {"C:\\Program Files\\My App": {"e": "d", "sd": SYS_DIR},
                                            "C:\\Program Files\\My App\\svc.exe": _signed()})  # fmt: skip
        assert "C:\\Program.exe" in asked and found == []

    def test_an_unquoted_path_another_account_may_get_ahead_of_is_hijackable(self):
        entry = {"m": "service", "k": "K", "n": "App", "c": "C:\\Apps\\My App\\svc.exe -k", "t": 16, "s": 2}
        found, _, _ = _judged([entry], {"C:\\Apps": {"e": "d", "sd": USERS_MODIFY},
                                        "C:\\Apps\\My App": {"e": "d", "sd": SYS_DIR},
                                        "C:\\Apps\\My App\\svc.exe": _signed()})  # fmt: skip
        (finding,) = found
        assert (
            finding["rule"]["id"] == "persistence.hijackable_autorun"
            and finding["package"]["path"] == "C:\\Apps\\My.exe"
        )
        assert "Windows looks for C:\\Apps\\My.exe first" in finding["title"]

    def test_windows_own_files_are_known_by_their_component_store_link(self):
        """Seen live: a non-administrator over the network reads NotSigned for every catalog-signed
        Windows file (notepad.exe too); each is a hard link into WinSxS."""
        entry = {"m": "service", "k": "K", "n": "Svc", "c": "C:\\Windows\\System32\\svc.exe", "t": 16, "s": 2}
        own = {"e": "f", "sd": SYS_FILE, "s": "NotSigned", "cs": True}
        assert _judged([entry], {"C:\\Windows\\System32\\svc.exe": own})[0] == []
        found = _judged([entry], {"C:\\Windows\\System32\\svc.exe": {**own, "cs": False}})[0]
        assert _rules(found) == {("persistence.unsigned_autorun", "high")}

    def test_a_program_named_like_another_is_a_copy_only_when_its_content_is_that_programs(self):
        """Seen live: QLogic and QUIC drivers whose version resources name a sibling driver."""
        entry = {"m": "service", "k": "K", "n": "drv", "c": "System32\\drivers\\evbd0a.sys", "t": 1, "s": 3}
        found = _judged([entry], {"C:\\Windows\\System32\\drivers\\evbd0a.sys": _signed(o="evbda.sys")})[0]
        assert found == []

    def test_a_run_key_program_without_a_signature_is_found(self):
        entry = {"m": "run", "k": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "n": "upd",  # pragma: allowlist secret
                 "c": "C:\\Users\\Public\\upd.exe /q"}  # fmt: skip  # pragma: allowlist secret
        found, _, _ = _judged([entry], {"C:\\Users\\Public": {"e": "d", "sd": SYS_DIR},
                                        "C:\\Users\\Public\\upd.exe": {"e": "f", "sd": SYS_FILE, "s": "NotSigned"}})  # fmt: skip
        assert _rules(found) == {("persistence.unsigned_autorun", "high")}

    def test_a_program_another_account_may_change_or_whose_folder_it_may_add_to_is_hijackable(self):
        entry = {"m": "service", "k": "K", "n": "Svc", "c": '"C:\\Tools\\svc.exe"', "t": 16, "s": 3}
        found, _, _ = _judged([entry], {"C:\\Tools": {"e": "d", "sd": USERS_MODIFY},
                                        "C:\\Tools\\svc.exe": _signed(USERS_MODIFY)})  # fmt: skip
        assert {f["title"].split("; ")[-1][:40] for f in found} and _rules(found) == {
            ("persistence.hijackable_autorun", "high")
        }
        assert len(found) == 1, "one finding per path: the file and its folder are the same place"

    def test_a_logon_screen_program_replaced_by_a_shell_and_a_debugger_redirect(self):
        sethc = "C:\\Windows\\System32\\sethc.exe"
        entries = [{"m": "logon_screen", "k": "winlogon", "n": "%SystemRoot%\\System32\\sethc.exe",
                    "c": "%SystemRoot%\\System32\\sethc.exe"},
                   {"m": "ifeo", "k": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image "
                    "File Execution Options\\utilman.exe", "n": "Debugger", "c": "C:\\Windows\\System32\\cmd.exe"},
                   {"m": "logon_screen", "k": "winlogon", "n": "utilman", "c": "%SystemRoot%\\System32\\utilman.exe"}]  # fmt: skip
        found, _, _ = _judged(entries, {sethc: _signed(o="Cmd.Exe.MUI", tw="C:\\Windows\\System32\\cmd.exe"),
                                        "C:\\Windows\\System32\\utilman.exe": _signed(o="utilman.exe.mui"),
                                        "C:\\Windows\\System32\\cmd.exe": _signed(o="Cmd.Exe.MUI")})  # fmt: skip
        assert _rules(found) == {("persistence.replaced_program", "high"), ("persistence.redirected_program", "high")}

    def test_a_service_key_or_descriptor_another_account_may_change(self):
        weak_key = SERVICE_KEY + "(A;;KA;;;BU)"
        weak_sd = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRCDCRP;;;AU)"
        for kd, sd in ((weak_key, SERVICE_SD), (SERVICE_KEY, weak_sd)):
            entry = {"m": "service", "k": "K", "n": "Svc", "c": "C:\\Windows\\System32\\svc.exe", "t": 16, "s": 4,
                     "kd": kd, "sd": sd}  # fmt: skip
            found, _, _ = _judged([entry], {})
            assert _rules(found) == {("persistence.hijackable_autorun", "high")}, (kd, sd)

    def test_a_tasks_own_descriptor_is_not_judged(self):
        """Seen live: Windows ships tasks whose descriptors grant Authenticated Users or NETWORK write;
        the Task Scheduler checks the principal again when a task is registered."""
        entry = {"m": "task", "k": "\\Microsoft\\Windows\\Speech\\SpeechModelDownloadTask", "n": "x",
                 "c": '"C:\\Windows\\System32\\speech.exe"', "u": "NETWORK SERVICE",
                 "kd": "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;NU)"}  # fmt: skip
        assert _judged([entry], {"C:\\Windows\\System32\\speech.exe": _signed()})[0] == []

    def test_a_path_folder_another_account_may_create_or_add_to(self):
        entries = [{"m": "path", "k": "environment", "n": "Path", "d": "C:\\Python27"},
                   {"m": "path", "k": "environment", "n": "Path", "d": "%SystemRoot%\\system32"}]  # fmt: skip
        found, _, _ = _judged(entries, {"C:\\Python27": {"e": "n", "up": "C:\\", "sd": ROOT}})
        assert [f["package"]["path"] for f in found] == ["C:\\Python27"], "users may make folders on the drive root"

    def test_an_accounts_own_startup_folder_is_its_own(self):
        own = "O:S-1-5-21-1-2-3-1005D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1-2-3-1005)"
        folder = "C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
        entry = {"m": "startup_folder", "k": folder, "n": "", "d": folder, "o": "S-1-5-21-1-2-3-1005"}
        assert _judged([entry], {folder: {"e": "d", "sd": own}})[0] == []
        assert len(_judged([{**entry, "o": None}], {folder: {"e": "d", "sd": own}})[0]) == 1

    def test_a_shortcut_is_judged_with_what_it_starts(self):
        folder = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"
        entry = {"m": "startup", "k": folder, "n": "a.lnk", "x": f"{folder}\\a.lnk", "tg": "C:\\x\\a.exe", "a": "-q"}
        found, _, _ = _judged([entry], {f"{folder}\\a.lnk": _signed(), "C:\\x\\a.exe": {"e": "f", "sd": SYS_FILE,
                                                                                       "s": "HashMismatch"}})  # fmt: skip
        assert [f["package"]["path"] for f in found] == ["C:\\x\\a.exe"] and "HashMismatch" in found[0]["title"]

    def test_code_hidden_in_an_encoded_command_is_its_own_finding(self):
        """Was an info note (2026-12-03: "fix this too"): the code is decoded, quoted, and the entry
        turned off by the plan."""
        entry = {
            "m": "task",
            "k": "\\Updater",
            "n": "Updater",
            "c": '"powershell.exe" -enc SQBFAFgA',
        }  # pragma: allowlist secret
        found, _, _ = _judged([entry], {"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe": _signed()})
        assert _rules(found) == {("persistence.encoded_autorun", "high")}
        assert "'IEX'" in found[0]["title"]

    def test_code_posture_cannot_read_is_an_info_note(self):
        entry = {"m": "task", "k": "\\Updater", "n": "Updater", "c": '"powershell.exe" -enc not*base64'}
        found, _, _ = _judged([entry], {"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe": _signed()})
        assert _rules(found) == {("persistence.untraced_autorun", "info")}

    def test_tasks_the_identity_may_not_open_are_read_from_the_cache_or_said(self):
        blob = (struct.pack("<H", 3) + _text("Author") + struct.pack("<H", 0x6666) + _text("")
                + _text("C:\\Users\\Public\\t.exe") + _text("") + _text("") + b"\0\0")  # fmt: skip
        unread = [{"p": "\\Hidden", "a": base64.b64encode(blob).decode()}, {"p": "\\Locked", "a": None}]
        found, gaps, _ = _judged([], {"C:\\Users\\Public\\t.exe": {"e": "f", "sd": SYS_FILE, "s": "NotSigned"}},
                                 unread=unread)  # fmt: skip
        assert _rules(found) == {("persistence.unsigned_autorun", "high")}
        assert gaps == ["1 scheduled tasks the scan identity may not read"]

    def test_places_only_an_administrator_may_read_are_said_apart(self):
        _, gaps, _ = _judged([], {}, denied=["WMI event subscriptions", "the task cache"])
        assert gaps == ["denied: WMI event subscriptions", "denied: the task cache"]

    def test_unsigned_system_files_and_what_keeps_a_host_partial(self):
        found, gaps, _ = _judged(
            [{"m": "run", "k": "K", "n": "x", "c": "C:\\Locked\\x.exe"}],
            {"C:\\Locked\\x.exe": {"e": "x"}},
            unsigned=[{"p": "C:\\Windows\\System32\\nc.exe", "s": "NotSigned"}],
            admins=None,
            gaps=["services: x"],
        )
        assert _rules(found) == {("integrity.unsigned_system_file", "high"), ("persistence.untraced_autorun", "info")}
        assert "which the scan identity may not read" in next(
            f["title"] for f in found if f["rule"]["severity"] == "info"
        )
        assert gaps == ["services: x", "the host's Administrators group was not read: only broad groups' rights are "
                        "judged", "denied: 1 files or folders"]  # fmt: skip

    def test_a_signature_windows_could_not_check_is_named_never_taken_as_unsigned(self):
        """On a domain controller a domain scan account gets UnknownError for Windows' own catalog-signed
        tools (seen live): a signature Windows could not check is an info note, not a high finding."""
        found, _gaps, _ = _judged([], {}, unsigned=[{"p": "C:\\Windows\\System32\\schtasks.exe", "s": "UnknownError"},
                                                    {"p": "C:\\Windows\\System32\\nc.exe", "s": "NotSigned"}])  # fmt: skip
        assert {(f["rule"]["id"], f["package"]["path"]) for f in found} == {
            ("persistence.untraced_autorun", "C:\\Windows\\System32\\schtasks.exe"),
            ("integrity.unsigned_system_file", "C:\\Windows\\System32\\nc.exe")}  # fmt: skip

    def test_unknown_error_with_a_signer_is_a_chain_windows_does_not_trust(self):
        """A self-signed certificate gives UnknownError with its signer: checked, and not valid."""
        found, _gaps, _ = _judged(
            [], {}, unsigned=[{"p": "C:\\Windows\\System32\\self.exe", "s": "UnknownError", "b": True}]
        )
        assert _rules(found) == {("integrity.unsigned_system_file", "high")}
        entry = {"m": "run", "k": "K", "n": "x", "c": "C:\\Tools\\x.exe"}
        signed = {"C:\\Tools\\x.exe": {"e": "f", "sd": SYS_FILE, "s": "UnknownError", "by": "CN=Contoso Updater"}}
        found, _gaps, _ = _judged([entry], signed)
        assert ("persistence.unsigned_autorun", "high") in _rules(found)
        signed["C:\\Tools\\x.exe"].pop("by")
        assert _rules(_judged([entry], signed)[0]) == {("persistence.untraced_autorun", "info")}

    def test_a_file_the_identity_may_not_read_is_not_taken_as_unsigned(self):
        entry = {"m": "run", "k": "K", "n": "x", "c": "C:\\Tools\\x.exe"}
        for status in ("unreadable", "error", None):
            found, gaps, _ = _judged([entry], {"C:\\Tools\\x.exe": {"e": "f", "sd": SYS_FILE, "s": status}})
            assert _rules(found) == {("persistence.untraced_autorun", "info")}, "named, never taken as unsigned"
            assert gaps == ["denied: 1 files or folders"], status

    def test_switched_off_libraries_are_not_loaded(self):
        entry = {"m": "appinit", "k": "K", "n": "AppInit_DLLs", "l": "C:\\x\\hook.dll", "s": 0}
        assert _judged([entry], {"C:\\x\\hook.dll": {"e": "f", "sd": SYS_FILE, "s": "NotSigned"}})[0] == []
        assert len(_judged([{**entry, "s": 1}], {"C:\\x\\hook.dll": {"e": "f", "sd": SYS_FILE, "s": "NotSigned"}})[0])

    @pytest.mark.parametrize("stdout", ["", "[]", '{"v": 2}', "{" * 100000, '{"v": 1, "entries": 5}'])
    def test_a_collection_posture_cannot_read_is_an_error_never_an_exception(self, stdout):
        with pytest.raises(we.EntriesError):
            we.parse(stdout)

    def test_long_distinct_unquoted_commands_are_planned_in_bounded_memory(self):
        """The review's case: 400 distinct 4 KB unquoted Run values (1.6 MiB) took 2.4 GB in plan()."""
        import resource
        import time

        entries = [{"m": "run", "k": "K", "n": str(i), "c": f"C:\\{i}" + " a" * 2000} for i in range(400)]
        collected = we.parse(_collection(entries, env={**ENV, **{f"V{i}": "x" for i in range(5000)}}))
        start, before = time.process_time(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        paths, cut = judge.plan(collected)
        assert cut and len(paths) == judge.MAX_PATHS and len(collected.env) <= we.MAX_ENV
        found, gaps, _ = judge.judge("h", collected, {}, cut)
        assert time.process_time() - start < 10
        assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before < 300_000, "kilobytes: under 300 MB"
        assert "more files than posture looks up" in gaps
        assert any("more blanks than posture follows" in f["title"] for f in found)

    def test_tasks_past_the_cache_bound_and_long_cached_actions(self):
        long_args = "x" * 30000
        blob = (struct.pack("<H", 3) + _text("Author") + struct.pack("<H", 0x6666) + _text("")
                + _text("C:\\Users\\Public\\t.exe") + _text(long_args) + _text("") + b"\0\0")  # fmt: skip
        found, gaps, _ = _judged([], {"C:\\Users\\Public\\t.exe": {"e": "f", "sd": SYS_FILE, "s": "NotSigned"}},
                                 unread=[{"p": "\\Long", "a": base64.b64encode(blob).decode()}], unread_cut=True)  # fmt: skip
        assert _rules(found) == {("persistence.unsigned_autorun", "high")}, "actions past 4 KB are still read"
        assert gaps == ["more scheduled tasks the scan identity may not open than posture reads"]

    def test_a_file_with_findings_that_can_no_longer_be_read_retires_nothing(self):
        entry = {"m": "run", "k": "K", "n": "x", "c": "C:\\Vendor\\svc.exe"}
        collected = we.parse(_collection([entry]))
        answer = judge.parse_files(json.dumps({"v": 1, "files": [{"p": "C:\\Vendor\\svc.exe", "e": "x"},
                                                                {"p": "C:\\Vendor", "e": "d", "sd": SYS_DIR}]}), None)  # fmt: skip
        _, gaps, _ = judge.judge("h", collected, answer, False, frozenset({"c:\\vendor\\svc.exe"}))
        assert gaps == ["1 files with findings the scan identity may no longer read"]
        assert judge.judge("h", collected, answer, False)[1] == [], "nothing held there: an unreadable file is a note"

    @pytest.mark.parametrize(
        ("program", "template", "target"),
        [("C:\\Windows\\System32\\wscript.exe", "wscript.exe //B C:\\ProgramData\\u\\evil.vbs", "C:\\ProgramData\\u\\evil.vbs"),
         ("C:\\Windows\\System32\\rundll32.exe", '"rundll32.exe" C:\\ProgramData\\u\\evil.dll,Run',
          "C:\\ProgramData\\u\\evil.dll"),
         ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
          "powershell.exe -File C:\\ProgramData\\u\\evil.ps1", "C:\\ProgramData\\u\\evil.ps1")],
        ids=["wscript", "rundll32", "powershell"],
    )  # fmt: skip
    def test_a_wmi_consumers_template_is_the_command_line_of_its_executable(self, program, template, target):
        """The re-review's case: the template's first word is argv[0], not the interpreter's argument."""
        entry = we.Entry(m="wmi", k="root/subscription", n="X", c=template, tg=program)
        files = [t.candidates for t in we.starts(entry, ENV).targets]
        assert files[0] == (program,) and (target,) in files
        assert ((target,) in [t.candidates for t in we.starts(we.Entry(m="wmi", k="r", n="X", c=template), ENV).targets]
                or target.endswith(".dll")), "without ExecutablePath the template alone runs"  # fmt: skip

    def test_a_wmi_consumer_running_cmd_with_a_batch_file(self):
        """Microsoft's documented form: ExecutablePath cmd.exe, CommandLineTemplate `/c <batch file>`."""
        entry = we.Entry(m="wmi", k="r", n="X", c="/c C:\\ProgramData\\u\\evil.bat",
                         tg="C:\\Windows\\System32\\cmd.exe")  # fmt: skip
        assert ("C:\\ProgramData\\u\\evil.bat",) in [t.candidates for t in we.starts(entry, ENV).targets]
        blank = we.Entry(
            m="wmi", k="r", n="X", c=" C:\\ProgramData\\u\\evil.vbs", tg="C:\\Windows\\System32\\wscript.exe"
        )
        assert ("C:\\ProgramData\\u\\evil.vbs",) in [t.candidates for t in we.starts(blank, ENV).targets]

    def test_held_folders_and_creatable_paths_key_their_findings(self):
        entry = {"m": "run", "k": "K", "n": "x", "c": "C:\\Vendor\\svc.exe"}
        collected = we.parse(_collection([entry]))
        answer = judge.parse_files(json.dumps({"v": 1, "files": [
            {"p": "C:\\Vendor\\svc.exe", "e": "f", "s": "Valid", "sd": SYS_FILE},
            {"p": "C:\\Vendor", "e": "d"}]}), None)  # fmt: skip
        _, gaps, _ = judge.judge("h", collected, answer, False, frozenset({"c:\\vendor\\svc.exe"}))
        assert gaps == ["1 files with findings the scan identity may no longer read"], "its folder was not read"

    def test_command_scripts_are_found_in_linear_time_and_bounded(self):
        import time

        code = "powershell -Command " + "; ".join(f"& C:\\s\\{i}.ps1" for i in range(500))
        found = wc.runs(code, ENV)
        assert len(found.files) <= wc.MAX_FILES + 1 and ("C:\\s\\0.ps1",) in found.files
        start = time.process_time()
        wc.runs("powershell -Command " + "C:\\" + "a" * 8000, ENV)
        assert time.process_time() - start < 0.5

    def test_regsvr32_and_command_scripts_keep_the_file_bound(self):
        found = wc.runs("regsvr32 " + " ".join(f"C:\\x\\{i}.dll" for i in range(500)), ENV)
        assert len(found.files) <= wc.MAX_FILES and any("more programs and files" in n for n in found.notes)

    def test_an_unread_descriptor_keeps_its_findings_held(self):
        entry = {"m": "run", "k": "K", "n": "x", "c": "C:\\Vendor\\svc.exe"}
        collected = we.parse(_collection([entry]))
        answer = judge.parse_files(json.dumps({"v": 1, "files": [
            {"p": "C:\\Vendor\\svc.exe", "e": "f", "s": "Valid"}, {"p": "C:\\Vendor", "e": "d", "sd": SYS_DIR}]}), None)  # fmt: skip
        _, gaps, _ = judge.judge("h", collected, answer, False, frozenset({"c:\\vendor\\svc.exe"}))
        assert gaps == ["1 files with findings the scan identity may no longer read"]

    def test_windows_own_environment_names_are_kept_past_the_bound(self):
        env = {f"V{i}": "x" for i in range(5000)} | {"SystemRoot": "D:\\Win"}
        collected = we.parse(_collection([], env=env))
        assert collected.env["SystemRoot"] == "D:\\Win" and len(collected.env) == we.MAX_ENV + 1

    def test_bare_libraries_get_dll_and_verifier_dlls_are_a_list(self):
        assert wc.runs("rundll32.exe shell32,Control_RunDLL", ENV).files[1][0] == "C:\\Windows\\System32\\shell32.dll"
        entry = we.Entry(m="ifeo", k="K\\app.exe", n="VerifierDlls", lib="vrfa.dll  vrfb.dll")
        assert [t.candidates[0] for t in we.starts(entry, ENV).targets] == [
            "C:\\Windows\\System32\\vrfa.dll", "C:\\Windows\\System32\\vrfb.dll"]  # fmt: skip

    def test_hostile_entries_are_bounded(self):
        entries = [{"m": "run", "k": "K", "n": str(i), "c": "C:\\a b " * 600} for i in range(300)]
        collected = we.parse(_collection(entries))
        paths, _ = judge.plan(collected)
        assert len(paths) <= judge.MAX_PATHS


class TestPlaybooks:
    @pytest.mark.parametrize("name", ["windows_autostart_tasks.yml", "windows_files_tasks.yml"])
    def test_the_collectors_only_read(self, name):
        doc = yaml.safe_load((PLAYBOOKS / name).read_text())
        play = (
            doc[0]
            if "hosts" in doc[0]
            else {"tasks": doc, "pre_tasks": [{"ansible.builtin.import_tasks": "scope_pin.yml"}]}
        )
        assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
        (task,) = play["tasks"]
        script = task["ansible.windows.win_powershell"]["script"]
        assert "{{" not in script, "nothing is templated into the script itself"
        for forbidden in ("Set-", "New-Item", "Remove-", "Start-Process", "CreateSubKey", "SetValue", "DeleteValue",
                          "Import-Module", ".Save(", "Register-", "Out-File", "Add-Type", "Invoke-Expression"):  # fmt: skip
            assert forbidden not in script, forbidden
        assert "become" not in str(play)

    def test_both_plays_run_the_one_collector_the_audit_one_as_the_audit_identity(self):
        from src.posture.executors.runner import BUILTIN_PLAYBOOKS, TASK_FILES

        (scan,) = yaml.safe_load((PLAYBOOKS / "collect_windows_autostart.yml").read_text())
        (audit,) = yaml.safe_load((PLAYBOOKS / "audit_windows_autostart.yml").read_text())
        for play in (scan, audit):
            assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
            assert play["tasks"] == [{"name": "Posture Windows autostart collector",
                                      "ansible.builtin.import_tasks": "windows_autostart_tasks.yml"}]  # fmt: skip
        assert [t["ansible.builtin.import_tasks"] for t in audit["pre_tasks"]] == [
            "scope_pin.yml",
            "audit_identity.yml",
        ]
        assert "windows_autostart_tasks.yml" in TASK_FILES and "windows_autostart_tasks.yml" not in BUILTIN_PLAYBOOKS

    def test_both_file_lookups_run_the_one_task_the_audit_one_as_the_audit_identity(self):
        """The file checks of the audit run are the administrator's own (a domain scan account cannot
        check catalog signatures on a domain controller)."""
        from src.posture.executors.runner import BUILTIN_PLAYBOOKS, TASK_FILES

        (scan,) = yaml.safe_load((PLAYBOOKS / "collect_windows_files.yml").read_text())
        (audit,) = yaml.safe_load((PLAYBOOKS / "audit_windows_files.yml").read_text())
        for play in (scan, audit):
            assert play["tasks"] == [{"name": "Posture Windows autostart file lookups",
                                      "ansible.builtin.import_tasks": "windows_files_tasks.yml"}]  # fmt: skip
        assert [t["ansible.builtin.import_tasks"] for t in audit["pre_tasks"]] == [
            "scope_pin.yml",
            "audit_identity.yml",
        ]
        assert "windows_files_tasks.yml" in TASK_FILES and "audit_windows_files.yml" in BUILTIN_PLAYBOOKS

    def test_the_collector_survives_odd_values_and_reads_each_profiler_switch(self):
        script = yaml.safe_load((PLAYBOOKS / "windows_autostart_tasks.yml").read_text())[0][
            "ansible.windows.win_powershell"]["script"]  # fmt: skip
        assert "[int]$type" not in script and "(Get-Value $key 'Type') -as [int]" in script, "a REG_SZ Type is skipped"
        assert "CORECLR_ENABLE_PROFILING" in script, ".NET Core's profilers have their own switch"
        assert "tg = [string]$consumer.ExecutablePath" in script, "both fields as stored"
        assert "$state.taskcut = $true" in script

    def test_the_file_lookup_reads_local_drive_paths_only(self):
        script = yaml.safe_load((PLAYBOOKS / "windows_files_tasks.yml").read_text())[0][
            "ansible.windows.win_powershell"]["script"]  # fmt: skip
        pattern = re.search(r"\$local = '([^']+)'", script)[1]
        local = re.compile(pattern)
        assert local.match("C:\\Windows\\System32\\x.exe") and local.match("C:\\")
        for remote in ("\\\\server\\share\\x.exe", "\\\\?\\C:\\x", "C:\\x:stream", "C:x", "C:/x", "\\x"):
            assert not local.match(remote), remote
        assert all(not p.startswith("\\\\") for p in judge.plan(we.parse(_collection(
            [{"m": "run", "k": "K", "n": "x", "c": "\\\\evil\\share\\x.exe"}])))[0])  # fmt: skip


class TestRuns:
    def test_two_runs_each_host_its_own_paths_one_ingest(self, monkeypatch):
        from datetime import UTC, datetime

        from src.posture import windows_autostart as layer
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.inventory.models import Host

        hosts = tuple(Host(n, f"id-{n}", None, (), (), "server", "psrp") for n in ("w1", "w2", "w3"))
        upd = {"m": "run", "k": "K", "n": "upd", "c": "C:\\Users\\Public\\upd.exe"}
        calls = []

        def run(ctx, selection, playbook, chosen, actor, extravars=None, identity="scan", inputs=None, timeouts=None):
            calls.append((playbook, tuple(h.name for h in chosen), extravars, inputs))
            results = tuple(HostResult(h.name, "ok") for h in chosen)
            if playbook == layer.PLAYBOOK:
                outputs = {"w1": {"autostart": {"stdout": _collection([upd])}},
                           "w2": {"autostart": {"stdout": _collection([])}},
                           "w3": {"autostart": {"stdout": "garbage"}}}  # fmt: skip
                return RunOutcome("r1", playbook, "successful", 0, results, (), outputs), None
            (name,) = extravars["posture_collect_paths"]
            asked = json.loads(base64.b64decode(inputs[extravars["posture_collect_paths"][name]]))["p"]
            files = [{"p": p, "e": "f", "sd": SYS_FILE, "s": "NotSigned"} if p.endswith("upd.exe") else
                     {"p": p, "e": "d", "sd": SYS_DIR} for p in asked]  # fmt: skip
            outputs = {name: {"files": {"stdout": json.dumps({"v": 1, "files": files})}}}
            return RunOutcome("r2", playbook, "successful", 0, results, (), outputs), None

        batches = []
        monkeypatch.setattr(layer, "_recorded_run", run)
        monkeypatch.setattr(layer, "_held", lambda ctx, host: (frozenset(), frozenset()))
        monkeypatch.setattr(layer, "ingest_batch", lambda ctx, content, *a, **k: batches.append(json.loads(content))
                            or {"status": "ingested", "counts": {}, "warning": None})  # fmt: skip
        ctx = type("Ctx", (), {"now": staticmethod(lambda: datetime(2026, 11, 22, tzinfo=UTC))})()
        _summary, warning, rows, ingested = layer.scan_windows_autostart(ctx, None, hosts, "tester")
        assert warning is None and [c[:2] for c in calls] == [(layer.PLAYBOOK, ("w1", "w2", "w3")),
                                                               (layer.FILES_PLAYBOOK, ("w1",))]  # fmt: skip
        by_host = {r["host"]: r for r in rows}
        assert by_host["w1"]["status"] == "scanned" and by_host["w1"]["findings"] == {"integrity": 1}
        assert by_host["w2"]["status"] == "scanned" and by_host["w3"]["status"] == "failed"
        (batch,) = batches
        assert batch["scanner"]["name"] == "windows-autostart" and len(batch["findings"]) == 1
        assert {c["host_id"] for c in batch["coverage"]} == {"id-w1", "id-w2"}
        assert ingested["windows-autostart"]["status"] == "ingested"

    @pytest.mark.parametrize(("user", "elevated", "used"), [("LAB\\audit", True, True), ("LAB\\other", True, False),
                                                            ("LAB\\audit", False, False)])  # fmt: skip
    def test_the_audit_identity_is_used_only_as_the_named_elevated_account(self, monkeypatch, user, elevated, used):
        from datetime import UTC, datetime

        from src.posture import windows_audit
        from src.posture import windows_autostart as layer
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.inventory.models import Host

        host = Host("dc", "id-dc", None, (), (), "server", "psrp", audit_user="audit", audit_password=True)
        wmi = {"m": "wmi", "k": "root/subscription", "n": "c", "c": "C:\\Users\\Public\\w.exe"}
        playbooks = []
        looked: dict[str, list[str]] = {}

        def run(ctx, selection, playbook, chosen, actor, extravars=None, identity="scan", inputs=None, timeouts=None):
            playbooks.append((playbook, identity))
            results = (HostResult("dc", "ok"),)
            if playbook in (layer.FILES_PLAYBOOK, layer.AUDIT_FILES_PLAYBOOK):
                (name,) = extravars["posture_collect_paths"]
                asked = json.loads(base64.b64decode(inputs[extravars["posture_collect_paths"][name]]))["p"]
                looked.setdefault(identity, []).extend(asked)
                # as on a domain controller: the domain scan account cannot check the signature, an administrator can
                status = "NotSigned" if identity == "audit" else "UnknownError"
                files = [{"p": p, "e": "f", "sd": SYS_FILE, "s": status} if p.endswith(".exe") else
                         {"p": p, "e": "d", "sd": SYS_DIR} for p in asked]  # fmt: skip
                return RunOutcome("r3", playbook, "successful", 0, results, (),
                                  {"dc": {"files": {"stdout": json.dumps({"v": 1, "files": files})}}}), None  # fmt: skip
            stdout = (_collection([wmi], user=user, elevated=elevated) if identity == "audit"
                      else _collection([], denied=["WMI event subscriptions"]))  # fmt: skip
            return RunOutcome(
                "r", playbook, "successful", 0, results, (), {"dc": {"autostart": {"stdout": stdout}}}
            ), None

        batches = []
        monkeypatch.setattr(layer, "_recorded_run", run)
        monkeypatch.setattr(layer, "_held", lambda ctx, host: (frozenset(), frozenset()))
        monkeypatch.setattr(windows_audit, "_in_container", lambda ctx, selection: False)
        monkeypatch.setattr(layer, "ingest_batch", lambda ctx, content, *a, **k: batches.append(json.loads(content))
                            or {"status": "ingested", "counts": {}, "warning": None})  # fmt: skip
        ctx = type("Ctx", (), {"now": staticmethod(lambda: datetime(2026, 11, 22, tzinfo=UTC))})()
        _summary, _warning, (row,), _ = layer.scan_windows_autostart(ctx, None, (host,), "tester")
        assert (layer.AUDIT_PLAYBOOK, "audit") in playbooks
        assert row["status"] == "scanned", "the scan identity read every place it may read"
        assert "only an administrator may read (posture_audit_user): WMI event subscriptions" in row["detail"]
        scanners = {b["scanner"]["name"]: b for b in batches}
        assert (
            scanners["windows-autostart"]["coverage"][0]["complete"] and not scanners["windows-autostart"]["findings"]
        )
        if used:
            assert row["findings"] == {"integrity": 1} and "as the audit identity" in row["detail"]
            assert len(scanners["windows-autostart-admin"]["findings"]) == 1, "its own scanner: only it retires them"
            assert (layer.AUDIT_FILES_PLAYBOOK, "audit") in playbooks, "the audit run's files are checked as it"
            assert "C:\\Users\\Public\\w.exe" in looked["audit"] and "C:\\Users\\Public\\w.exe" not in looked.get(
                "scan", []
            ), "and only as it: the scan account's answers would feed no view"
            (finding,) = scanners["windows-autostart-admin"]["findings"]
            assert (finding["rule"]["id"], finding["rule"]["severity"]) == ("persistence.unsigned_autorun", "high"), (
                "an administrator sees NotSigned where the domain scan account gets UnknownError"
            )
        else:
            assert row["findings"] == {} and "nothing it read is used" in row["detail"]
            assert "windows-autostart-admin" not in scanners


class TestFourthReview:
    """The re-review of 969af7e: two scripts in one PowerShell stretch, case variants of the
    environment, and WMI templates read as their programs read them."""

    def test_two_scripts_with_no_separator_between_them(self):
        found = wc.runs('powershell.exe -Command "if (Test-Path C:\\u\\flag.ps1) { C:\\u\\run.ps1 }"', ENV)
        assert ("C:\\u\\flag.ps1",) in found.files and ("C:\\u\\run.ps1",) in found.files

    def test_scripts_take_linear_time_whatever_repeats(self):
        import time

        for unit in (".ps1", "a.ps1 ", "C:\\", "C:\\a.ps1"):
            code = "powershell -Command " + unit * (64_000 // len(unit))
            start = time.process_time()
            wc.runs(code, ENV)
            assert time.process_time() - start < 0.5, unit

    def test_one_environment_value_per_name_whatever_its_case(self):
        import itertools

        name = "commonprogramfiles"
        variants = {
            "".join(c) for c in itertools.islice(itertools.product(*((ch.lower(), ch.upper()) for ch in name)), 5000)
        }
        env = dict.fromkeys(sorted(variants), "C:\\x") | {"SystemRoot": "C:\\Windows", "Path": 5, "TEMP": "y" * 99_999}
        collected = we.parse(_collection([], env=env))
        assert sum(k.lower() == name for k in collected.env) == 1
        assert "Path" not in collected.env and len(collected.env["TEMP"]) <= we.MAX_ENV_VALUE

    def test_only_cmd_reads_a_wmi_template_whole(self):
        args_only = we.Entry(m="wmi", k="r", n="X", c="C:\\u\\evil.vbs", tg="C:\\Windows\\System32\\wscript.exe")
        assert ("C:\\u\\evil.vbs",) not in [t.candidates for t in we.starts(args_only, ENV).targets], (
            "argv[0]: nothing runs"
        )
        tab = we.Entry(m="wmi", k="r", n="X", c="wscript.exe\tC:\\u\\evil.vbs", tg="C:\\Windows\\System32\\wscript.exe")
        assert ("C:\\u\\evil.vbs",) in [t.candidates for t in we.starts(tab, ENV).targets], "a tab ends argv[0]"
        notes = we.starts(we.Entry(m="wmi", k="r", n="X", c="cscript.exe //B C:\\u\\x.vbs",
                                   tg="C:\\Windows\\System32\\cscript.exe"), ENV).notes  # fmt: skip
        assert not any("relative to a folder" in n for n in notes)


class TestFifthReview:
    """The re-review of 17de451: expansion bounded, overlong paths said, and Windows PowerShell's
    first plain operand read as a command."""

    def test_an_expansion_never_grows_past_a_command_line(self):
        import time

        env = {**ENV, "a": "%a%" * 1365, "Path": ";".join(f"C:\\Vendor{i}\\bin" for i in range(150))}
        start = time.process_time()
        for line in ('"' + "%a%" * 1365, "%Path%" * 681, "x" + "%a%" * 1364):
            found = wc.runs(line, env)
            assert all(len(c) <= wc.MAX_CANDIDATE for files in found.files for c in files)
        assert len(wc.expand("%a%" * 1365, env)) <= wc.MAX_COMMAND and time.process_time() - start < 2

    def test_an_overlong_program_path_is_said_not_looked_up(self):
        found = wc.runs('"C:\\' + "a" * 2000 + '.exe"', ENV)
        assert found.files == () and any("longer than posture looks up" in n for n in found.notes)

    def test_windows_powershell_runs_a_first_plain_operand_as_a_command(self):
        found = wc.runs("powershell.exe powershell.exe -File C:\\u\\e.ps1", ENV)
        assert ("C:\\u\\e.ps1",) in found.files
        found = wc.runs("powershell.exe & 'C:\\u\\x.ps1'", ENV)
        assert ("C:\\u\\x.ps1",) in found.files
        assert ("C:\\u\\e.ps1",) not in wc.runs("pwsh.exe pwsh.exe -File C:\\u\\e.ps1", ENV).files, "pwsh: -File"


class TestSixthReview:
    """The re-review of 9a6c9c5: text expanded once, every path bounded where it leaves the reader,
    the PATH search worked out once per environment, and the judge stopping where the plan stops."""

    def test_a_command_line_is_expanded_once(self):
        env = {**ENV, "a": "%b%", "b": "x" * 4096}
        found = wc.runs("regsvr32 " + " ".join(f"C:\\x\\{i}%a%.dll" for i in range(3)), env)
        assert {("C:\\x\\0%b%.dll",), ("C:\\x\\1%b%.dll",), ("C:\\x\\2%b%.dll",)} <= set(found.files), "%b% stays: once"

    def test_no_path_leaves_the_reader_longer_than_posture_looks_up(self):
        env = {**ENV, "b": "x" * 4096}
        found = wc.runs("regsvr32 C:\\x\\%b%.dll lib%b%", env)
        assert all(len(c) <= wc.MAX_CANDIDATE for files in found.files for c in files)
        assert any("longer than posture looks up" in n for n in found.notes)
        starts = we.starts(we.Entry(m="startup_folder", k="K", n="x", d="C:\\x\\%b%"), env)
        assert starts.targets == [] and any("longer than posture looks up" in n for n in starts.notes)

    def test_the_path_search_is_worked_out_once_per_environment(self, monkeypatch):
        calls = []
        real = wc.search_path
        monkeypatch.setattr(wc, "search_path", lambda env: calls.append(1) or real(env))
        env = {**ENV, "Path": "C:\\Tools;C:\\Bin"}
        for i in range(50):
            wc.runs(f"tool{i} x", env)
        assert len(calls) == 1

    def test_dotdot_segments_cost_linear_time(self):
        import time

        start = time.process_time()
        wc.windows_path("C:\\" + "x\\" * 4000 + "..\\" * 4000 + "y", ENV)
        assert time.process_time() - start < 0.5

    def test_the_judge_stops_where_the_plan_stops(self):
        entries = [{"m": "run", "k": "K", "n": str(i), "c": f"C:\\v{i}\\a.exe"} for i in range(3000)]
        collected = we.parse(_collection(entries))
        paths, cut = judge.plan(collected)
        assert cut and len(paths) == judge.MAX_PATHS
        _found, gaps, denied = judge.judge("h", collected, {}, cut)
        assert "more files than posture looks up" in gaps
        assert int(denied[-1].split()[0]) <= judge.MAX_PATHS + 2


class TestSeventhReview:
    """The re-review of b54a5e9: the judge counts paths exactly as the plan does, and keeps judging
    who may change each entry past where it stops; cmd /c still expands its own line again."""

    def test_unc_and_relative_paths_do_not_stop_the_judge_before_the_plan(self):
        entries = [{"m": "user_run", "k": "HKCU\\R", "n": f"u{i}", "c": f"\\\\srv\\s\\{i}.exe"} for i in range(1990)]
        entries += [{"m": "run", "k": "K", "n": f"c{i}", "c": f"C:\\ok\\{i}.exe"} for i in range(2100)]
        entries.append({"m": "run", "k": "K", "n": "evil", "c": "C:\\u\\evil.exe"})
        collected = we.parse(_collection(entries))
        paths, cut = judge.plan(collected)
        assert not cut and "C:\\u\\evil.exe" in paths
        files = [{"p": p, "e": "f", "s": "Valid", "sd": SYS_FILE} for p in paths if p.endswith(".exe")]
        files = [f if f["p"] != "C:\\u\\evil.exe" else {**f, "s": "NotSigned"} for f in files]
        answer = judge.parse_files(json.dumps({"v": 1, "files": files}), None)
        found, gaps, _denied = judge.judge("h", collected, answer, cut)
        assert (
            any(f["package"]["path"] == "C:\\u\\evil.exe" for f in found)
            and "more files than posture looks up" not in gaps
        )

    def test_cmd_expands_its_own_line_again(self):
        env = {**ENV, "F": "%G%", "G": "C:\\u\\e.bat"}
        for line in ("cmd /c %F%", 'cmd.exe /c "%F% & echo"', "cmd /c cmd /c %F%"):
            assert ("C:\\u\\e.bat",) in wc.runs(line, env).files, line


def test_past_the_cut_what_was_looked_up_is_still_judged():
    """The re-review of 5b6f22e: a machine PATH folder looked up for an earlier entry is judged
    even when the plan was cut before the PATH entry itself."""
    entries = [{"m": "run", "k": "K", "n": "a7", "c": "C:\\A7\\x.exe"}]
    entries += [{"m": "run", "k": "K", "n": f"v{i}", "c": f"C:\\A0\\p{i}.exe"} for i in range(4000)]
    entries.append({"m": "path", "k": "environment", "n": "Path", "d": "C:\\A7"})
    collected = we.parse(_collection(entries))
    paths, cut = judge.plan(collected)
    assert cut and "C:\\A7" in paths
    open_folder = "O:BAD:AI(A;;FA;;;BA)(A;;FA;;;SY)(A;OICIID;0x1301bf;;;AU)"
    files = [{"p": p, "e": "f", "s": "Valid", "sd": SYS_FILE} if p.lower().endswith(".exe") else
             {"p": p, "e": "d", "sd": open_folder if p.lower() == "c:\\a7" else SYS_DIR} for p in paths]  # fmt: skip
    answer = judge.parse_files(json.dumps({"v": 1, "files": files}), None)
    found, _gaps, _denied = judge.judge("h", collected, answer, cut)
    assert any(f["package"]["path"] == "C:\\A7" and "machine PATH" in f["title"] for f in found)


class TestCmdStartAndCall:
    """cmd's start and call run the command they are given; Windows PowerShell 5.1's first operand
    is a command (pwsh 7's a file)."""

    @pytest.mark.parametrize(
        ("line", "runs"),
        [("cmd /c start /min C:\\Users\\Public\\x.exe", "C:\\Users\\Public\\x.exe"),
         ('cmd.exe /c start "" "C:\\Program Files\\V\\x.exe" -a', "C:\\Program Files\\V\\x.exe"),
         ("cmd /c start /D C:\\tmp /B C:\\u\\y.exe", "C:\\u\\y.exe"),
         ("cmd /c call C:\\u\\b.bat x", "C:\\u\\b.bat"),
         ("cmd /c @start /wait C:\\u\\z.exe & echo ok", "C:\\u\\z.exe"),
         ("powershell.exe -NoProfile \"& 'C:\\Program Files\\V\\x.ps1' -Arg 1\"", "C:\\Program Files\\V\\x.ps1"),
         ("powershell.exe C:\\V\\s0.ps1; C:\\V\\s1.ps1", "C:\\V\\s1.ps1"),
         ("pwsh.exe C:\\V\\p.ps1", "C:\\V\\p.ps1"),
         ('cmd /c start /min "" C:\\u\\t.exe', "C:\\u\\t.exe"),
         ('cmd /c start /wait "" "C:\\Program Files\\V\\x.exe" /S', "C:\\Program Files\\V\\x.exe"),
         ('cmd /c start /D"C:\\Program Files\\V" C:\\u\\d.exe', "C:\\u\\d.exe"),
         ("cmd /c start/min C:\\u\\m.exe", "C:\\u\\m.exe"), ("cmd /c call start C:\\u\\c.exe", "C:\\u\\c.exe")],
    )  # fmt: skip
    def test_what_runs_is_named(self, line, runs):
        assert (runs,) in wc.runs(line, ENV).files, line

    @pytest.mark.parametrize("line", ["cmd /c call :label", "cmd /c start", 'cmd /c start "title only"'])
    def test_nothing_runs(self, line):
        assert wc.runs(line, ENV).files[1:] == (), line


def test_cmd_lines_with_long_blank_runs_cost_linear_time():
    """The review of dc8a6cc: _cmd's split and its /c search backtracked over runs of blanks."""
    import time

    start = time.process_time()
    for line in ("cmd /c a" + " " * 8000 + "b", "cmd" + " /c" * 2000 + "\nx", "cmd /c x" + " &" * 3000):
        wc.runs(line, ENV)
    assert time.process_time() - start < 1


def test_without_the_administrator_s_file_checks_the_admin_view_retires_nothing(monkeypatch):
    """The admin view is the administrator's own file checks or it is partial: it never claims to be
    complete on the scan account's answers (which may not see what an administrator sees)."""
    from datetime import UTC, datetime

    from src.posture import windows_audit
    from src.posture import windows_autostart as layer
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host

    host = Host("dc", "id-dc", None, (), (), "server", "psrp", audit_user="audit", audit_password=True)
    wmi = {"m": "wmi", "k": "root/subscription", "n": "c", "c": "C:\\Users\\Public\\w.exe"}

    def run(ctx, selection, playbook, chosen, actor, extravars=None, identity="scan", inputs=None, timeouts=None):
        if playbook == layer.AUDIT_FILES_PLAYBOOK:
            return RunOutcome("r4", playbook, "failed", 2, (HostResult("dc", "failed", "unreachable"),), (), {}), None
        results = (HostResult("dc", "ok"),)
        if playbook == layer.FILES_PLAYBOOK:
            (name,) = extravars["posture_collect_paths"]
            asked = json.loads(base64.b64decode(inputs[extravars["posture_collect_paths"][name]]))["p"]
            files = [{"p": p, "e": "f", "sd": SYS_FILE, "s": "NotSigned"} if p.endswith(".exe") else
                     {"p": p, "e": "d", "sd": SYS_DIR} for p in asked]  # fmt: skip
            return RunOutcome("r3", playbook, "successful", 0, results, (),
                              {"dc": {"files": {"stdout": json.dumps({"v": 1, "files": files})}}}), None  # fmt: skip
        stdout = (_collection([wmi], user="LAB\\audit", elevated=True) if identity == "audit"
                  else _collection([], denied=["WMI event subscriptions"]))  # fmt: skip
        return RunOutcome("r", playbook, "successful", 0, results, (), {"dc": {"autostart": {"stdout": stdout}}}), None

    batches = []
    monkeypatch.setattr(layer, "_recorded_run", run)
    monkeypatch.setattr(layer, "_held", lambda ctx, host: (frozenset(), frozenset()))
    monkeypatch.setattr(windows_audit, "_in_container", lambda ctx, selection: False)
    monkeypatch.setattr(layer, "ingest_batch", lambda ctx, content, *a, **k: batches.append(json.loads(content))
                        or {"status": "ingested", "counts": {}, "warning": None})  # fmt: skip
    ctx = type("Ctx", (), {"now": staticmethod(lambda: datetime(2026, 11, 22, tzinfo=UTC))})()
    _summary, _warning, (row,), _ = layer.scan_windows_autostart(ctx, None, (host,), "tester")
    admin = next(b for b in batches if b["scanner"]["name"] == "windows-autostart-admin")
    assert row["status"] == "partial" and not admin["coverage"][0]["complete"], "nothing it found retires"


def test_a_task_name_with_no_task_behind_it_is_no_unread_task():
    """Windows Server images keep task-cache names whose definition is gone (dc2022, 2026-12-03: 23 such,
    even SYSTEM gets 'file not found'): nothing runs, so they are no gap; a task the identity may not
    read is still one."""
    collected = we.parse(_collection([], unread=[{"p": "\\Microsoft\\Windows\\WS\\WSTask", "a": None, "o": True},
                                                 {"p": "\\Hidden\\Real", "a": None, "o": False}]))  # fmt: skip
    assert collected.orphans == 1 and [p for p, _ in collected.unread] == ["\\Hidden\\Real"]
    _found, gaps, _denied = judge.judge("h", collected, {}, False)
    assert gaps == ["1 scheduled tasks the scan identity may not read"]


def _scan(monkeypatch, scan_doc: dict, held: frozenset[str] = frozenset(), unreadable: frozenset[str] = frozenset(),
          admin_doc: dict | None = None, accounts: frozenset[str] = frozenset()):  # fmt: skip
    """scan_windows_autostart on one domain controller with an audit identity: the administrator's run
    complete, the scan identity's as `scan_doc` says. (row, {scanner: batch})."""
    from datetime import UTC, datetime

    from src.posture import windows_audit
    from src.posture import windows_autostart as layer
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host

    host = Host("dc", "id-dc", None, (), (), "server", "psrp", audit_user="audit", audit_password=True)
    run_key = {"m": "run", "k": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "n": "v",  # pragma: allowlist secret
               "c": "C:\\Windows\\System32\\ok.exe"}  # fmt: skip

    def run(ctx, selection, playbook, chosen, actor, extravars=None, identity="scan", inputs=None, timeouts=None):
        results = (HostResult("dc", "ok"),)
        if playbook in (layer.FILES_PLAYBOOK, layer.AUDIT_FILES_PLAYBOOK):
            (name,) = extravars["posture_collect_paths"]
            asked = json.loads(base64.b64decode(inputs[extravars["posture_collect_paths"][name]]))["p"]
            files = [{"p": p, "e": "x"} if identity == "scan" and p.lower() in unreadable else
                     _signed() if p.endswith(".exe") else {"p": p, "e": "d", "sd": SYS_DIR} for p in asked]  # fmt: skip
            files = [{"p": p, **f} if "p" not in f else f for p, f in zip(asked, files, strict=True)]
            return RunOutcome("r3", playbook, "successful", 0, results, (),
                              {"dc": {"files": {"stdout": json.dumps({"v": 1, "files": files})}}}), None  # fmt: skip
        stdout = (_collection([run_key], user="LAB\\audit", elevated=True, **(admin_doc or {})) if identity == "audit"
                  else _collection([run_key], **scan_doc))  # fmt: skip
        return RunOutcome("r", playbook, "successful", 0, results, (), {"dc": {"autostart": {"stdout": stdout}}}), None

    batches = {}
    monkeypatch.setattr(layer, "_recorded_run", run)
    monkeypatch.setattr(layer, "_held", lambda ctx, host: (held, accounts))
    monkeypatch.setattr(windows_audit, "_in_container", lambda ctx, selection: False)
    monkeypatch.setattr(layer, "ingest_batch", lambda ctx, content, *a, **k: batches.update(
        {json.loads(content)["scanner"]["name"]: json.loads(content)}) or {"status": "ingested", "counts": {},
                                                                          "warning": None})  # fmt: skip
    ctx = type("Ctx", (), {"now": staticmethod(lambda: datetime(2026, 12, 4, tzinfo=UTC))})()
    _summary, _warning, (row,), _ = layer.scan_windows_autostart(ctx, None, (host,), "tester")
    return row, batches


def test_a_complete_administrator_read_retires_what_neither_run_reports(monkeypatch):
    """dc2022, 2026-12-03: the scan identity's read is partial on a domain controller, so findings from
    an earlier machine of the same name stayed open for ever. The administrator read every place: what
    neither run reports is not on the host."""
    row, batches = _scan(monkeypatch, {"gaps": ["the task cache: access denied"]})
    assert batches["windows-autostart-admin"]["coverage"][0]["complete"] is True
    assert batches["windows-autostart"]["coverage"][0]["complete"] is True, "its findings retire too"
    assert row["status"] == "scanned"


def test_a_finding_in_a_file_the_scan_identity_can_no_longer_read_keeps_its_run_partial(monkeypatch):
    """Retiring that source while the administrator's run still reports the finding would be a
    conflict, not a fix: the scan identity's run stays partial."""
    ok = "c:\\windows\\system32\\ok.exe"
    row, batches = _scan(monkeypatch, {"gaps": ["the task cache: access denied"]}, held=frozenset({ok}),
                         unreadable=frozenset({ok}))  # fmt: skip
    assert batches["windows-autostart-admin"]["coverage"][0]["complete"] is True
    assert batches["windows-autostart"]["coverage"][0]["complete"] is False


AWAY = "S-1-5-21-1-2-3-1104"
NOT_LOGGED_ON = [f"the registry autostarts of {AWAY} (not logged on: its registry is not loaded)"]


def test_a_finding_from_an_account_not_logged_on_now_retires_nothing(monkeypatch):
    """PR 70 review: a Run value in one account's own registry raised a finding while it was logged
    on; logged off, its registry is not loaded, and a complete run would mark the finding fixed with
    the program and the value still there. Neither run retires anything until that account is read."""
    row, batches = _scan(monkeypatch, {"user_gaps": NOT_LOGGED_ON}, admin_doc={"user_gaps": NOT_LOGGED_ON},
                         accounts=frozenset({AWAY}))  # fmt: skip
    assert batches["windows-autostart-admin"]["coverage"][0]["complete"] is False
    assert batches["windows-autostart"]["coverage"][0]["complete"] is False
    assert row["status"] == "partial" and "1 account(s) not logged on now" in row["detail"], row


def test_an_account_not_logged_on_that_raised_no_finding_changes_nothing(monkeypatch):
    """dc2022 has two accounts never logged on (posture's own): the runs stay complete, as before."""
    row, batches = _scan(monkeypatch, {"user_gaps": NOT_LOGGED_ON}, admin_doc={"user_gaps": NOT_LOGGED_ON},
                         accounts=frozenset({"S-1-5-21-1-2-3-1105"}))  # fmt: skip
    assert batches["windows-autostart-admin"]["coverage"][0]["complete"] is True
    assert batches["windows-autostart"]["coverage"][0]["complete"] is True and row["status"] == "scanned"


def test_the_accounts_a_finding_came_from_are_read_from_its_title_and_the_places_it_names():
    from src.posture import windows_autostart as layer

    user_run = f"user_run HKEY_USERS\\{AWAY.lower()}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X"
    said = [{"title": f"{user_run} starts C:\\Users\\bob\\x.exe, which is not signed"},
            {"title": "run HKEY_LOCAL_MACHINE\\SOFTWARE\\Run\\Y starts C:\\y.exe", "advice": f"Also: {user_run}"},
            {"title": "C:\\Apps: S-1-5-21-1-2-3-1106 may change it"}]  # fmt: skip
    findings = [{"posture": {"untrusted": s}} for s in said]  # where the store keeps the scanner's words
    assert layer._named_accounts(findings) == frozenset({AWAY}), "only an entry in an account's own registry"
    assert layer._named_accounts([{"title": said[0]["title"]}]) == frozenset(), "a top-level title is not the store's"


def test_every_place_that_starts_a_flagged_program_is_named_on_its_finding():
    """dc2022, 2026-12-03: a Run key, a task and a WMI subscription all start labupd.exe; the finding
    named only the Run key, so the WMI subscription was never shown."""
    tool = "C:\\Users\\Public\\labupd.exe"
    entries = [{"m": "run", "k": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "n": "LabUpd",  # pragma: allowlist secret
                "c": tool},
               {"m": "wmi", "k": "root/subscription", "n": "LabConsumer", "c": tool}]  # fmt: skip
    found, _gaps, _asked = _judged(entries, {tool: {"e": "f", "sd": SYS_FILE, "s": "NotSigned"}})
    (unsigned,) = [f for f in found if f["rule"]["id"] == "persistence.unsigned_autorun"]
    assert "LabUpd" in unsigned["title"] and "LabConsumer" in unsigned["advice"], unsigned


class TestEncodedCommands:
    """-EncodedCommand is base64 of UTF-16LE: posture decodes it, judges the scripts it names and says
    the code (the range's LabEncoded task: `echo hi`, as SYSTEM at logon)."""

    LAB = "powershell.exe -NoProfile -EncodedCommand ZQBjAGgAbwAgAGgAaQA="  # pragma: allowlist secret

    def test_the_code_is_decoded_and_quoted(self):
        runs = wc.runs(self.LAB, ENV)
        assert any(n.startswith(wc.ENCODED) and "'echo hi'" in n for n in runs.notes), runs

    def test_a_script_the_code_names_is_judged(self):
        code = base64.b64encode("& 'C:\\Lab\\run.ps1' -x".encode("utf-16-le")).decode()
        assert ("C:\\Lab\\run.ps1",) in wc.runs(f"powershell -ec {code}", ENV).files

    def test_code_that_is_not_base64_of_utf16_is_said_as_before(self):
        runs = wc.runs("powershell -EncodedCommand not*base64", ENV)
        assert "it runs an encoded PowerShell command, which posture does not read" in runs.notes

    @pytest.mark.parametrize("cut", [4093, 4094, 4095, 4096])
    def test_a_command_cut_short_is_still_decoded_and_its_own_finding(self, cut):
        """PR 70 review: the collector keeps 4096 characters of a command line; a longer encoded command
        cut there did not decode, and stayed a lead. Real ones are often several KB."""
        code = "Write-Output start; " + "$x = 1; " * 600
        command = f"powershell.exe -NoProfile -EncodedCommand {base64.b64encode(code.encode('utf-16-le')).decode()}"
        runs = wc.runs(command[:cut], ENV)
        (note,) = [n for n in runs.notes if n.startswith(wc.ENCODED)]
        assert "Write-Output start" in note and note.endswith(wc.CUT), note
        task = {"m": "task", "k": "\\LabLong", "n": "LabLong", "c": command[:cut], "u": "SYSTEM", "s": True}
        found, _gaps, _asked = _judged([task], {})
        assert [f["rule"]["id"] for f in found] == ["persistence.encoded_autorun"], found

    def test_it_is_its_own_finding(self):
        task = {"m": "task", "k": "\\LabEncoded", "n": "LabEncoded", "c": self.LAB, "u": "SYSTEM", "s": True}
        found, _gaps, _asked = _judged([task], {})
        (hit,) = [f for f in found if f["rule"]["id"] == "persistence.encoded_autorun"]
        assert hit["rule"]["severity"] == "high" and "echo hi" in hit["title"], hit


def test_an_entry_turned_off_that_hides_its_code_is_only_a_lead():
    """dc2022, 2026-12-04: the plan disabled LabEncoded, and the finding stayed open (17 of 18 verified):
    a disabled task starts nothing."""
    task = {"m": "task", "k": "\\LabEncoded", "n": "LabEncoded", "u": "SYSTEM", "s": False,
            "c": "powershell.exe -NoProfile -EncodedCommand ZQBjAGgAbwAgAGgAaQA="}  # fmt: skip  # pragma: allowlist secret
    found, _gaps, _asked = _judged([task], {})
    assert _rules(found) == {("persistence.untraced_autorun", "info")} and "turned off" in found[0]["title"], found
