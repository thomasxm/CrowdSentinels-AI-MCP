"""Windows host fixes (src/posture/remediation/win_fix.py, win_fix_script.py, win_acl.py): from the
autostart check's findings to an approved PowerShell plan that disables the entries that start a
program, moves the program aside or has Windows put its own copy back, and takes write away from
accounts that are not administrators; every change with an undo.

The generated PowerShell is parsed with pwsh's own parser here (skipped where pwsh is missing),
and each hostile value is shown to stay one string."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.posture.test_windows_autostart import ADMINS, SERVICE_KEY, SERVICE_SD, USERS_MODIFY, _collection

from src.posture.remediation import win_acl, win_fix
from src.posture.remediation.win_fix_script import scripts
from src.posture.scanners import windows_acl as acl
from src.posture.scanners import windows_entries as we

DOMAIN = "S-1-5-21-1-2-3"
PWSH = os.path.realpath(shutil.which("pwsh") or "pwsh")  # the binary itself: tests run with a PATH of links
HOSTILE = "C:\\Users\\Public\\a'b\u2019$(Remove-Item C:\\x)`$y.exe"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


class TestNarrowing:
    def test_write_is_taken_from_users_and_the_dacl_is_protected(self):
        new = win_acl.narrowed(USERS_MODIFY, "file", frozenset(ADMINS), DOMAIN)
        assert new.startswith("D:PAI") and "ID" not in new
        assert not acl.writers(acl.parse(new, DOMAIN), win_acl.WANTED["file"], frozenset(ADMINS))
        assert "(A;OICI;0x1200a9;;;BU)" in new, "Users keep read and run"
        assert "(A;OICI;FA;;;BA)" in new and "(A;OICI;FA;;;SY)" in new, "administrators keep everything"

    def test_a_generic_grant_becomes_read_and_a_right_less_entry_goes(self):
        new = win_acl.narrowed("O:BAD:(A;;GA;;;AU)(A;;0x2;;;WD)(A;;FA;;;BA)", "file", None, None)
        assert "(A;;0x1200a9;;;AU)" in new and ";;;WD)" not in new

    def test_a_service_and_a_key(self):
        writable_sd = SERVICE_SD.replace("(A;;CCLCSWLOCRRC;;;IU)", "(A;;CCDCLCSWRPWPDTLOCRRC;;;IU)")
        assert acl.writers(acl.parse(writable_sd), acl.SERVICE_CHANGE, None)
        assert not acl.writers(
            acl.parse(win_acl.narrowed(writable_sd, "service", None, None)), acl.SERVICE_CHANGE, None
        )
        writable_key = SERVICE_KEY.replace("(A;ID;KR;;;BU)", "(A;ID;KA;;;BU)")
        new = win_acl.narrowed(writable_key, "key", frozenset(ADMINS), DOMAIN)
        assert not acl.writers(acl.parse(new, DOMAIN), acl.KEY_WRITE, frozenset(ADMINS))

    def test_what_posture_cannot_read_is_refused(self):
        for sddl in ("O:BAD:NO_ACCESS_CONTROL", "garbage", "O:BAD:(A;;ZZ;;;BU)"):
            with pytest.raises(win_acl.Unfixable):
                win_acl.narrowed(sddl, "file", None, None)
        assert "(A;;FA;;;XX)" in win_acl.narrowed("O:BAD:(A;;FA;;;XX)", "file", None, None), "not placed: kept"


# --- the scripts ---------------------------------------------------------------------------------

RUN_KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"  # pragma: allowlist secret
LAB_KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Lab"  # pragma: allowlist secret
SERVICE_REG = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LabSvc"  # pragma: allowlist secret
STEPS = [
    {"op": "value_remove", "key": RUN_KEY,
     "value": "a'b", "kind": "String", "data": _b64(HOSTILE)},
    {"op": "value_set", "key": "HKEY_LOCAL_MACHINE\\SOFTWARE\\x", "value": "Userinit", "kind": "String",
     "data": _b64("a,b"), "new": _b64("a")},
    {"op": "service_off", "name": "lab'svc", "start": 2, "running": True},
    {"op": "task_off", "path": "\\", "name": "Lab'Task", "enabled": True},
    {"op": "acl", "kind": "file", "path": HOSTILE, "sddl": USERS_MODIFY, "new": "D:PAI(A;;FA;;;BA)"},
    {"op": "acl", "kind": "key", "path": "HKEY_LOCAL_MACHINE\\SYSTEM\\x", "sddl": SERVICE_KEY, "new": "D:P(A;;KA;;;BA)"},
    {"op": "service_sd", "name": "svc", "sddl": SERVICE_SD, "new": "D:(A;;CCLCSWLOCRRC;;;AU)"},
    {"op": "quarantine", "path": HOSTILE, "sha256": "a" * 64, "sddl": USERS_MODIFY},
    {"op": "sfc", "path": "C:\\Windows\\System32\\sethc.exe", "sha256": "b" * 64, "sddl": USERS_MODIFY},
]  # fmt: skip


def _pwsh_errors(text: str) -> list[str]:
    probe = (
        "$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseInput("
        "[Console]::In.ReadToEnd(), [ref]$t, [ref]$e); $e | ForEach-Object { $_.Message }"
    )
    ran = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", probe], input=text,
                         capture_output=True, text=True, timeout=120)  # fmt: skip
    assert ran.returncode == 0, ran.stderr
    return [line for line in ran.stdout.splitlines() if line.strip()]


def _pwsh_starts() -> bool:
    """pwsh is here and starts (.NET needs more address space than a tight `ulimit -v` gives)."""
    try:
        return subprocess.run([PWSH, "-NoProfile", "-Command", "1"], capture_output=True, timeout=60).returncode == 0
    except OSError:
        return False


@pytest.mark.skipif(not _pwsh_starts(), reason="no pwsh that starts here")
def test_both_scripts_parse_and_a_hostile_value_stays_one_string():
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    assert _pwsh_errors(fix) == [] and _pwsh_errors(undo) == []
    from src.posture.remediation.guidance_windows import quoted

    command = f"[Console]::OutputEncoding = [Text.Encoding]::UTF8; Write-Output {quoted(HOSTILE)}"
    encoded = base64.b64encode(command.encode("utf-16-le")).decode()
    ran = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                         capture_output=True, timeout=60)  # fmt: skip
    assert ran.stdout.decode("utf-8").rstrip("\n") == HOSTILE


def test_the_undo_reverses_the_order():
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    numbers = [line.split("Report ")[1].split()[0] for line in undo.splitlines() if line.startswith("try {")]
    assert numbers == sorted(numbers, key=int, reverse=True)
    assert sum(line.startswith("try {") for line in fix.splitlines()) == len(STEPS) + 1, "each step's, and the folder's"


# --- the planner ---------------------------------------------------------------------------------


def _finding(rule: str, path: str, scanner: str = "windows-autostart") -> dict:
    return {"rule": {"id": rule, "severity": "high"}, "host": {"id": "w1"}, "package": {"name": "x", "path": path},
            "posture": {"fingerprint": secrets.token_hex(32), "sources": [{"scanner": scanner}]}}  # fmt: skip


RUN = RUN_KEY
WINLOGON = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
IFEO = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe"
TOOL = "C:\\Users\\Public\\labtool.exe"
ENTRIES = [
    {"m": "run", "k": RUN, "n": "LabUpd", "c": TOOL},
    {"m": "winlogon", "k": WINLOGON, "n": "Userinit", "c": f"C:\\Windows\\system32\\userinit.exe,{TOOL},"},
    {"m": "service", "k": SERVICE_REG, "n": "LabSvc",
     "c": f'"{TOOL}" -run', "t": 16, "s": 2, "kd": SERVICE_KEY, "sd": SERVICE_SD},
    {"m": "task", "k": "\\LabTask", "n": "LabTask", "c": f"{TOOL} /x", "s": True},  # as the collector records it
    {"m": "ifeo", "k": IFEO, "n": "Debugger", "c": "C:\\Windows\\System32\\cmd.exe"},
    {"m": "path", "k": "environment", "n": "Path", "d": "C:\\LabMissing"},
]  # fmt: skip


def _plan(findings: list[dict], facts: dict[int, dict]) -> win_fix._Plan:
    collected = we.parse(_collection(ENTRIES, elevated=True))
    plan = win_fix._Plan(collected)
    intents = [i for f in findings for i in win_fix._intents(plan, f)]
    for intent in intents:
        request = plan.requests[intent["ask"]]
        win_fix._step(plan, intent, facts(request))
    return plan


def _facts(request: dict) -> dict:
    kind = request["t"]
    if kind == "file":
        if request["p"].lower() == "c:\\labmissing":
            return {"ok": True, "exists": False}
        return {"ok": True, "exists": True, "folder": request["p"] == "C:\\Users\\Public", "sha256": "c" * 64,
                "sddl": USERS_MODIFY, "protected": request["p"].lower().endswith("sethc.exe"), "sig": "NotSigned",
                "twin": "C:\\Windows\\System32\\cmd.exe"}  # still a copy of the program it names  # fmt: skip
    if kind == "value":
        data = {"LabUpd": TOOL, "Userinit": f"C:\\Windows\\system32\\userinit.exe,{TOOL},", "Debugger": "cmd.exe",
                "Path": "%SystemRoot%\\system32;C:\\LabMissing;%SystemRoot%"}[request["n"]]  # fmt: skip
        return {
            "ok": True,
            "exists": True,
            "kind": "ExpandString" if request["n"] == "Path" else "String",
            "data": _b64(data),
        }
    if kind == "svc":
        return {"ok": True, "exists": True, "start": 2, "running": True, "sddl": SERVICE_SD, "image": TOOL}
    if kind == "task":  # only the one task, asked for by its folder: a full path reads as gone
        return {"ok": True, "exists": (request["p"], request["n"]) == ("\\", "LabTask"), "enabled": True}
    return {"ok": True, "exists": True, "sddl": SERVICE_KEY}


def test_an_unsigned_program_has_what_starts_it_disabled_then_moves():
    plan = _plan([_finding("persistence.unsigned_autorun", TOOL)], _facts)
    steps = win_fix._merge(plan.steps)
    ops = [(s["op"], s.get("name") or s.get("value") or s.get("path")) for s in steps]
    assert ops == [("value_remove", "LabUpd"), ("value_set", "Userinit"), ("service_off", "LabSvc"),
                   ("task_off", "LabTask"), ("quarantine", TOOL)]  # fmt: skip
    userinit = next(s for s in steps if s["op"] == "value_set")
    assert base64.b64decode(userinit["new"]).decode() == "C:\\Windows\\system32\\userinit.exe,"


def test_a_protected_system_program_is_put_back_by_windows():
    plan = _plan([_finding("persistence.replaced_program", "C:\\Windows\\System32\\sethc.exe")], _facts)
    assert [s["op"] for s in plan.steps] == ["sfc"]


def test_a_redirect_is_removed_and_a_missing_path_folder_leaves_the_path():
    plan = _plan([_finding("persistence.redirected_program", f"{IFEO}\\Debugger"),
                  _finding("persistence.hijackable_autorun", "C:\\LabMissing")], _facts)  # fmt: skip
    steps = win_fix._merge(plan.steps)
    assert [(s["op"], s["value"]) for s in steps if s["op"].startswith("value")] == [("value_remove", "Debugger"),
                                                                                    ("value_set", "Path")]  # fmt: skip
    path = next(s for s in steps if s["value"] == "Path")
    assert base64.b64decode(path["new"]).decode() == "%SystemRoot%\\system32;%SystemRoot%"


def test_a_writable_program_and_its_folder_are_narrowed_with_their_old_descriptor_kept():
    plan = _plan([_finding("persistence.hijackable_autorun", TOOL)], _facts)
    narrowed = [s for s in plan.steps if s["op"] == "acl"]
    assert [s["path"] for s in narrowed] == [TOOL], "the Public folder is every user's by design: never narrowed"
    assert any("every user may write by design" in n for n in plan.notes)
    assert all(s["sddl"] == USERS_MODIFY and not acl.writers(acl.parse(s["new"], DOMAIN), win_acl.WANTED["file"],
                                                             frozenset(ADMINS)) for s in narrowed)  # fmt: skip


def test_only_the_windows_checks_own_findings_are_planned():
    assert not win_fix._own(_finding("persistence.unsigned_autorun", TOOL, scanner="imported"))
    assert win_fix._own(_finding("persistence.unsigned_autorun", TOOL, scanner="windows-autostart-admin"))


def test_a_target_that_changed_or_went_is_named_not_changed():
    plan = _plan([_finding("persistence.unsigned_autorun", TOOL)], lambda r: {"ok": True, "exists": False})
    assert plan.steps == [] and any("no longer there" in n for n in plan.notes)


def test_the_check_and_the_apply_run_as_the_windows_patch_identity():
    import yaml
    from tests.posture.test_windows_autostart import PLAYBOOKS

    for name in (
        "remediate_windows_fix_collect.yml",
        "remediate_windows_fix_facts.yml",
        "remediate_windows_fix_apply.yml",
    ):
        play = yaml.safe_load((PLAYBOOKS / name).read_text())[0]
        assert play["pre_tasks"][1]["ansible.builtin.import_tasks"] == "winpatch_identity.yml", name
    apply = yaml.safe_load((PLAYBOOKS / "remediate_windows_fix_apply.yml").read_text())[0]
    block = next(t for t in apply["tasks"] if "block" in t)
    assert [t["name"] for t in block["block"]][:3] == ["Copy the approved script (verbatim)", "Script as approved",
                                                      "collect: script_matches"]  # fmt: skip


def test_the_apply_judge_reads_the_script_s_own_words():
    from src.posture.remediation.apply import _winfix_result

    entry = {"name": "w1", "actions": [{}, {}]}
    done = _winfix_result(entry, {"script_matches": {}, "fix": {"rc": 0, "stdout": "posture: host fixes done"}}, "ok")
    assert done["status"] == "applied"
    failed = _winfix_result(
        entry, {"script_matches": {}, "fix": {"rc": 1, "stdout": "posture: 2 failed x (y)\n"}}, "ok"
    )
    assert failed["status"] == "failed" and failed["reasons"] == ["2 failed x (y)"]
    assert _winfix_result(entry, {"script_matches": {"failed": True}}, "failed")["status"] == "untouched"
    assert json.dumps(done)


# --- the Windows baseline (HardeningKitty's registry checks) ------------------------------------


def _check(item: str, recommended: str, path: str = "SOFTWARE\\Policies\\Lab"):
    from src.posture.scanners.hardeningkitty import Check

    return Check("1100", "Cat", "A setting", path, item, "0", recommended, "=", "high")


@pytest.mark.parametrize(("item", "recommended", "wanted"), [
    ("NoLMHash", "1", ("DWord", "1")), ("AutoAdminLogon", "0", ("String", "0")),
    ("Machine", "System\\A;System\\B", ("MultiString", "System\\A\0System\\B")),
    ("SMB1", "Disabled", ("String", "Disabled")), ("ASRRules", "x", None)])  # fmt: skip
def test_values_are_written_as_hardeningkittys_own_apply_mode_writes_them(item, recommended, wanted):
    from src.posture.remediation.win_baseline import value_of

    assert value_of(_check(item, recommended)) == wanted


def test_a_failed_check_becomes_a_setting_with_the_old_value_kept():
    from src.posture.remediation import win_baseline

    check = _check("NoLMHash", "1")
    finding = {"rule": {"id": check.rule_id, "ruleset": "finding_list_x"}, "posture": {"fingerprint": "f" * 64}}
    notes: list[str] = []
    intents, requests = win_baseline._intents([finding], {("finding_list_x", check.rule_id): check}, notes)
    assert requests == [{"t": "value", "k": LAB_KEY, "n": "NoLMHash"}]
    (step,) = win_baseline._steps(intents, [{"ok": True, "exists": True, "kind": "DWord", "data": _b64("0")}], notes)
    assert step["op"] == "reg_set" and base64.b64decode(step["new"]) == b"1" and step["old_exists"]
    assert base64.b64decode(step["old_data"]) == b"0" and step["findings"] == ["f" * 64]
    unknown = {"rule": {"id": "hardeningkitty.1:00000000", "ruleset": "x"}, "posture": {"fingerprint": "e" * 64}}
    assert win_baseline._intents([unknown], {}, notes)[0] == [] and "re-scan" in notes[-1]


@pytest.mark.skipif(not _pwsh_starts(), reason="no pwsh that starts here")
def test_a_baseline_script_parses():
    step = {"op": "reg_set", "key": LAB_KEY, "value": "NoLMHash", "kind": "DWord",
            "new": _b64("1"), "old_exists": False, "old_kind": "DWord", "old_data": "", "findings": []}  # fmt: skip
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", [step])
    assert _pwsh_errors(fix) == [] and _pwsh_errors(undo) == [] and "DeleteValue" in undo


# --- review round 1: what the plan must never do ---------------------------------------------------


def test_the_scripts_are_ascii_whatever_the_host_names():
    cyrillic = "C:\\Users\\x\\Xт; calc.exe; $n = т.bat"
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", [{**STEPS[-2], "path": cyrillic}])
    assert fix.isascii() and undo.isascii() and "calc.exe" not in fix


def _plan_with(entries: list[dict], findings: list[dict], facts) -> win_fix._Plan:
    plan = win_fix._Plan(we.parse(_collection(entries, elevated=True)))
    intents = [i for f in findings for i in win_fix._intents(plan, f)]
    win_fix._host_steps(plan, intents, [facts(r) for r in plan.requests])
    return plan


def test_a_protected_file_is_only_put_back_and_its_entries_stay():
    svchost = "C:\\Windows\\system32\\svchost.exe"
    rpcss = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\RpcSs"  # pragma: allowlist secret
    entries = [{"m": "service", "k": rpcss, "n": "RpcSs",
                "c": f"{svchost} -k rpcss", "t": 32, "s": 2}]  # fmt: skip
    plan = _plan_with(entries, [_finding("persistence.replaced_program", svchost)],
                      lambda r: {**_facts(r), "protected": True, "twin": "C:\\Windows\\System32\\cmd.exe"}
                      if r["t"] == "file" else _facts(r))  # fmt: skip
    assert [s["op"] for s in plan.steps] == ["sfc"]


def test_a_file_valid_to_an_administrator_is_left_alone():
    plan = _plan_with(ENTRIES, [_finding("persistence.unsigned_autorun", TOOL)],
                      lambda r: {**_facts(r), "sig": "Valid"} if r["t"] == "file" else _facts(r))  # fmt: skip
    assert plan.steps == [] and any("valid when an administrator reads it" in n for n in plan.notes)


def test_a_list_value_never_loses_its_last_program_and_a_multi_string_only_its_element():
    only = [{"m": "winlogon", "k": WINLOGON, "n": "Userinit", "c": f"{TOOL},"}]
    plan = _plan_with(only, [_finding("persistence.unsigned_autorun", TOOL)],
                      lambda r: {**_facts(r), "data": _b64(f"{TOOL},")} if r["t"] == "value" else _facts(r))  # fmt: skip
    assert plan.steps == [] and any("is all it lists" in n and "the program stays" in n for n in plan.notes), (
        "neither the value nor the program it starts: either would stop anyone logging on")  # fmt: skip
    lsa_key = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\OSConfig"  # pragma: allowlist secret
    ssp = "C:\\Windows\\System32\\labssp.dll"
    lsa = [{"m": "lsa", "k": lsa_key, "n": "Security Packages", "l": "labssp"}]

    def multi(r):
        if r["t"] == "value":
            return {"ok": True, "exists": True, "kind": "MultiString", "data": _b64("kerberos\0msv1_0\0labssp")}
        return {**_facts(r), "protected": False}

    plan = _plan_with(lsa, [_finding("persistence.unsigned_autorun", ssp)], multi)
    steps = {s["op"]: s for s in plan.steps}
    assert base64.b64decode(steps["value_set"]["new"]).decode() == "kerberos\0msv1_0"
    assert "value_remove" not in steps, "a multi-string is never removed whole"


def test_a_drive_root_is_never_narrowed_and_an_existing_path_folder_stays_in_the_path():
    root = [{"m": "path", "k": "environment", "n": "Path", "d": "C:\\Python39"}]

    def facts(r):
        return {**_facts(r), "exists": True, "folder": True, "sddl": USERS_MODIFY} if r["t"] == "file" else _facts(r)

    plan = _plan_with(root, [_finding("persistence.hijackable_autorun", "C:\\Python39")], facts)
    assert [s["path"] for s in plan.steps] == ["C:\\Python39"], "narrowed; never C:\\, never out of the PATH"
    assert any("drive's root" in n for n in plan.notes)


def test_a_malformed_answer_is_a_note_never_an_exception():
    plan = _plan_with(ENTRIES, [_finding("persistence.unsigned_autorun", TOOL)],
                      lambda r: {"ok": True, "exists": True, "start": "x", "kind": 7, "data": "!!", "sha256": None})  # fmt: skip
    assert plan.steps == [] and plan.notes


def test_a_baseline_value_that_cannot_pass_its_own_check_is_never_written():
    from src.posture.remediation.win_baseline import value_of
    from src.posture.scanners.hardeningkitty import Check

    order = Check(
        "18.6.18", "Cat", "Cipher order", "SOFTWARE\\Policies\\x", "Functions", "", "TLS_RSA_", "notcontains", "high"
    )
    caption = Check("2.3.7", "Cat", "Caption", "SOFTWARE\\x", "LegalNoticeCaption", "", "", "!=", "low")
    assert value_of(order) is None and value_of(caption) is None


def test_the_undo_acts_only_on_what_the_fix_recorded():
    _fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    for line in undo.splitlines():
        if line.startswith("try {"):
            assert "(Left " in line, line[:80]


def test_a_replaced_program_is_put_back_even_though_its_copy_is_signed():
    """A replaced program is a byte-for-byte copy of a signed Microsoft program: an administrator's
    check says Valid, and it is still the finding."""
    sethc = "C:\\Windows\\System32\\sethc.exe"
    plan = _plan_with([], [_finding("persistence.replaced_program", sethc)],
                      lambda r: {**_facts(r), "protected": True, "sig": "Valid",
                                 "twin": "C:\\Windows\\System32\\cmd.exe"})  # fmt: skip
    assert [s["op"] for s in plan.steps] == ["sfc"]


def test_a_program_that_is_no_longer_a_copy_is_not_repaired():
    """dc2022, 2026-12-03: a Magnify.exe finding from an earlier machine of that name was planned for
    System File Checker although the file was Windows' own; the step could only fail. The planner's
    host check says whether it is still a copy now."""
    magnify = "C:\\Windows\\System32\\Magnify.exe"
    plan = _plan_with([], [_finding("persistence.replaced_program", magnify)],
                      lambda r: {**_facts(r), "protected": True, "sig": "Valid", "twin": None})  # fmt: skip
    assert plan.steps == [] and any("no longer a copy" in n for n in plan.notes)


@pytest.mark.parametrize("order", [("persistence.replaced_program", "persistence.unsigned_autorun"),
                                   ("persistence.unsigned_autorun", "persistence.replaced_program")])  # fmt: skip
def test_a_program_that_moves_takes_its_service_with_it_whatever_else_is_found(order):
    """dc2022, 2026-12-03 (LabSvc4): a copy of a signed program is valid to an administrator (one
    finding: nothing to fix) and a replaced program (another: moved aside). The file moved and the
    service that starts it stayed, pointing at nothing. Whatever starts a file that moves is turned off."""
    plan = _plan_with(ENTRIES, [_finding(rule, TOOL) for rule in order],
                      lambda r: {**_facts(r), "sig": "Valid", "twin": "C:\\Windows\\System32\\notepad.exe"}
                      if r["t"] == "file" else _facts(r))  # fmt: skip
    ops = {(s["op"], s.get("name") or s.get("path")) for s in plan.steps}
    assert ("quarantine", TOOL) in ops and ("service_off", "LabSvc") in ops, ops


def test_only_a_signature_an_administrator_finds_not_valid_moves_a_file():
    def with_sig(sig, signer=False):
        return _plan_with(ENTRIES, [_finding("persistence.unsigned_autorun", TOOL)],
                          lambda r: {**_facts(r), "sig": sig, "signer": signer} if r["t"] == "file" else _facts(r))  # fmt: skip

    for unconfirmed in ("UnknownError", "", None, "Valid "):
        plan = with_sig(unconfirmed)
        assert plan.steps == [] and any("could not confirm it is unsigned" in n for n in plan.notes), unconfirmed
    for confirmed, signer in (
        ("NotSigned", False),
        ("HashMismatch", False),
        ("UnknownError", True),
        ("NotSupportedFileFormat", False),
    ):
        assert "quarantine" in [s["op"] for s in with_sig(confirmed, signer).steps], confirmed


def test_a_host_string_that_cannot_become_a_script_is_that_hosts_row():
    plan = win_fix._Plan(we.parse(_collection(ENTRIES, elevated=True)))
    plan.steps = [{"op": "acl", "kind": "file", "path": "C:\\x", "sddl": "D:\ud800", "new": "D:", "findings": ["f"]}]
    host = SimpleNamespace(name="h1", host_id="h1", connect_target="h1")
    with pytest.raises(win_fix.MAX_HOST_ERRORS):  # make_win_fix_plan turns it into a failed row for this host
        win_fix._entry("plan-20261123T000000Z-0000abcd", host, [], plan, None)
    assert "except MAX_HOST_ERRORS as exc:\n            entries.append(_entry(" in Path(win_fix.__file__).read_text()


# --- the quarantine steps, run by pwsh (Linux paths; NTFS's own rules are the lab's to show) --------

ACL_STUBS = r"""
function Get-Acl { $o = [pscustomobject]@{ Sddl = 'O:BAD:(A;;FA;;;BA)' }
    $o | Add-Member -MemberType ScriptMethod -Name SetSecurityDescriptorSddlForm -Value { param($a, $b) } -PassThru }
function Set-Acl { }
function Set-Dacl { }
"""


def _run_step(tmp_path: Path, script: str, number: int) -> str:
    """The script's head and its step `number`, run by pwsh with $Q in tmp_path."""
    lines = script.splitlines()
    head = "\n".join(lines[: next(i for i, line in enumerate(lines) if line.startswith(("try {", "if (-not")))])
    step = next(line for line in lines if line.startswith("try {") and f"Report {number} " in line)
    body = f"{head}\n$Q = '{tmp_path / 'q'}'\n$Done = Join-Path $Q 'done'\n{ACL_STUBS}\n{step}\n"
    (tmp_path / "step.ps1").write_text(body)
    ran = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(tmp_path / "step.ps1")],
                         capture_output=True, text=True, timeout=120)  # fmt: skip
    return ran.stdout + ran.stderr


@pytest.mark.skipif(not _pwsh_starts(), reason="no pwsh that starts here")
def test_the_quarantine_moves_only_through_real_folders_and_its_undo_puts_back(tmp_path):
    (tmp_path / "q").mkdir()
    folder = tmp_path / "Startup"
    folder.mkdir()
    tool = folder / "agent.exe"
    tool.write_bytes(b"MZ planted")
    digest = hashlib.sha256(b"MZ planted").hexdigest()
    step = [{"op": "quarantine", "path": str(tool), "sha256": digest, "sddl": USERS_MODIFY}]
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", step, root=str(tmp_path))
    out = _run_step(tmp_path, fix, 1)
    assert "posture: 1 done" in out and not tool.exists() and (tmp_path / "q" / "1").read_bytes() == b"MZ planted", out
    out = _run_step(tmp_path, undo, 1)
    assert "posture: 1 done" in out and tool.read_bytes() == b"MZ planted", out
    assert not list(folder.glob("*.pin")), "the pin is gone once the file is back"


@pytest.mark.skipif(not _pwsh_starts(), reason="no pwsh that starts here")
def test_a_folder_swapped_for_a_link_is_never_moved_through(tmp_path):
    (tmp_path / "q").mkdir()
    real, elsewhere = tmp_path / "Startup", tmp_path / "Programs"
    elsewhere.mkdir()
    (elsewhere / "agent.exe").write_bytes(b"MZ someone else's")
    real.symlink_to(elsewhere, target_is_directory=True)  # the user swapped Startup for a link
    digest = hashlib.sha256(b"MZ someone else's").hexdigest()  # even with the very bytes the plan saw
    fix, _ = scripts("plan-20261123T000000Z-0000abcd", "h1", [{"op": "quarantine", "path": str(real / "agent.exe"),
                                                              "sha256": digest, "sddl": USERS_MODIFY}], root=str(tmp_path))  # fmt: skip
    out = _run_step(tmp_path, fix, 1)
    assert "posture: 1 skipped" in out and (elsewhere / "agent.exe").exists(), out
    (tmp_path / "planted.exe").write_bytes(b"MZ x")
    (tmp_path / "link.exe").symlink_to(tmp_path / "planted.exe")
    fix, _ = scripts("plan-20261123T000000Z-0000abcd", "h1", [{"op": "quarantine", "path": str(tmp_path / "link.exe"),
                                                              "sha256": hashlib.sha256(b"MZ x").hexdigest(), "sddl": ""}], root=str(tmp_path))  # fmt: skip
    assert "posture: 1 skipped" in _run_step(tmp_path, fix, 1), "a link itself is never taken for the file"


@pytest.mark.skipif(not _pwsh_starts(), reason="no pwsh that starts here")
def test_the_undo_never_puts_back_through_a_folder_now_a_link(tmp_path):
    (tmp_path / "q").mkdir()
    folder, system = tmp_path / "Startup", tmp_path / "System32"
    folder.mkdir()
    system.mkdir()
    (folder / "agent.exe").write_bytes(b"MZ planted")
    step = [{"op": "quarantine", "path": str(folder / "agent.exe"),
             "sha256": hashlib.sha256(b"MZ planted").hexdigest(), "sddl": USERS_MODIFY}]  # fmt: skip
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", step, root=str(tmp_path))
    assert "posture: 1 done" in _run_step(tmp_path, fix, 1)
    folder.rmdir()
    folder.symlink_to(system, target_is_directory=True)  # Startup swapped for a link to a system folder
    out = _run_step(tmp_path, undo, 1)
    assert "posture: 1 skipped" in out and not list(system.iterdir()) and (tmp_path / "q" / "1").exists(), out


def test_a_shell_path_with_spaces_is_kept_like_any_other():
    """Shell and Userinit are usually unquoted paths with spaces: Windows tries C:\\Program.exe first,
    and the program it finds is still all the value lists."""
    kiosk = "C:\\Program Files\\Kiosk App\\kiosk.exe"
    shell = [{"m": "winlogon", "k": WINLOGON, "n": "Shell", "c": kiosk}]

    def facts(r):
        if r["t"] == "value":
            return {"ok": True, "exists": True, "kind": "String", "data": _b64(kiosk)}
        if r["t"] == "file" and r["p"] in ("C:\\Program.exe", "C:\\Program Files\\Kiosk.exe"):
            return {"ok": True, "exists": False}  # the paths Windows tries first: missing, as on a real host
        return _facts(r)

    plan = _plan_with(shell, [_finding("persistence.unsigned_autorun", kiosk)], facts)
    assert plan.steps == [] and any("the program stays" in n for n in plan.notes)


def test_two_flagged_programs_of_one_value_leave_it_in_one_step():
    other = "C:\\Users\\Public\\labother.exe"
    two = [
        {"m": "winlogon", "k": WINLOGON, "n": "Userinit", "c": f"C:\\Windows\\system32\\userinit.exe,{TOOL},{other},"}
    ]

    def facts(r):
        if r["t"] == "value":
            return {
                "ok": True,
                "exists": True,
                "kind": "String",
                "data": _b64(f"C:\\Windows\\system32\\userinit.exe,{TOOL},{other},"),
            }
        return _facts(r)

    plan = _plan_with(
        two, [_finding("persistence.unsigned_autorun", TOOL), _finding("persistence.unsigned_autorun", other)], facts
    )
    values = [s for s in plan.steps if s["op"] == "value_set"]
    assert len(values) == 1 and base64.b64decode(values[0]["new"]).decode() == "C:\\Windows\\system32\\userinit.exe,"
    assert len(values[0]["findings"]) == 2


@pytest.mark.skipif(not _pwsh_starts(), reason="no pwsh that starts here")
def test_a_file_changed_between_its_hash_and_its_move_stays_in_quarantine(tmp_path):
    (tmp_path / "q").mkdir()
    folder = tmp_path / "Startup"
    folder.mkdir()
    (folder / "agent.exe").write_bytes(b"MZ planted")
    step = [{"op": "quarantine", "path": str(folder / "agent.exe"),
             "sha256": hashlib.sha256(b"MZ planted").hexdigest(), "sddl": USERS_MODIFY}]  # fmt: skip
    fix, _ = scripts("plan-20261123T000000Z-0000abcd", "h1", step, root=str(tmp_path))
    swap = ("function Move-Item { param($LiteralPath, $Destination) [IO.File]::WriteAllText($LiteralPath, 'other'); "
            "Microsoft.PowerShell.Management\\Move-Item -LiteralPath $LiteralPath -Destination $Destination }\n")  # fmt: skip
    head, rest = fix.split("\ntry { Make-Quarantine }", 1)
    out = _run_step(tmp_path, head + "\n" + swap + "\ntry { Make-Quarantine }" + rest, 1)
    assert "posture: 1 failed" in out and "kept in" in out, out
    assert not (folder / "agent.exe").exists() and (tmp_path / "q" / "1").read_bytes() == b"other", "never moved back"
    assert not list(folder.glob("*.pin"))


def test_the_quarantine_folders_are_made_closed_and_hold_only_posture_s_files():
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    make = fix[fix.index("function Make-Quarantine") :]
    assert make.index("Closed-Folder $d") < make.index("icacls.exe $d /setowner") and "Ours-Inside $Q" in make
    assert "(Ours-Inside $Q)" in undo.split("\n", 200)[-1] or "-not (Ours-Inside $Q)" in undo
    assert "O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" in fix


def test_an_entry_windows_resolves_to_another_program_is_never_changed():
    """Run `ctfmon.exe` starts System32's copy; an unsigned ctfmon.exe later in the search order is
    moved, the entry stays."""
    run = [{"m": "run", "k": RUN_KEY, "n": "ctf", "c": "ctfmon.exe"}]
    planted = "C:\\Windows\\ctfmon.exe"

    def facts(r):
        if r["t"] == "value":
            return {"ok": True, "exists": True, "kind": "String", "data": _b64("ctfmon.exe")}
        return _facts(r)  # every file there, System32's ctfmon.exe too

    plan = _plan_with(run, [_finding("persistence.unsigned_autorun", planted)], facts)
    assert [s["op"] for s in plan.steps] == ["quarantine"] and any("another program before" in n for n in plan.notes)


def test_the_undo_trusts_only_its_own_records_never_a_kept_file_s_owner():
    _fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    head = undo[undo.index("function Ours-Inside") :]
    body = head[: head.index("\n}\n")]
    assert "@('done', 'manifest')" in body and "Get-ChildItem" not in body
    assert "WindowsIdentity]::GetCurrent().User.Value" in undo, "a client edition makes the creator the owner"


def test_only_the_dacl_is_written_never_an_owner_windows_refuses():
    fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    assert "Set-Acl" not in fix and "Set-Acl" not in undo
    assert "GetAccessControl('Access')" in fix and "Set-Dacl " in undo


def test_a_shell_program_posture_cannot_tell_windows_reaches_is_kept():
    kiosk = "C:\\Program Files\\Kiosk App\\kiosk.exe"
    shell = [{"m": "winlogon", "k": WINLOGON, "n": "Shell", "c": kiosk}]

    def facts(r):
        if r["t"] == "value":
            return {"ok": True, "exists": True, "kind": "String", "data": _b64(kiosk)}
        if r["t"] == "file" and r["p"] == "C:\\Program.exe":
            return {"ok": False, "why": "not read"}
        if r["t"] == "file" and r["p"] == "C:\\Program Files\\Kiosk.exe":
            return {"ok": True, "exists": False}
        return _facts(r)

    plan = _plan_with(shell, [_finding("persistence.unsigned_autorun", kiosk)], facts)
    assert plan.steps == [], "neither the value nor the program: logon may need it"


def test_a_file_that_moves_is_not_also_narrowed():
    """Narrowing a file that then moves out leaves the undo nothing to put back (seen live): the move
    settles who may change it, and its undo puts its own descriptor back."""
    plan = _plan_with(ENTRIES, [_finding("persistence.unsigned_autorun", TOOL), _finding("persistence.hijackable_autorun", TOOL)],
                      lambda r: {**_facts(r), "sddl": USERS_MODIFY} if r["t"] == "file" else _facts(r))  # fmt: skip
    files = [s for s in plan.steps if s.get("path") == TOOL]
    assert [s["op"] for s in files] == ["quarantine"] and len(files[0]["findings"]) == 2


def test_the_undo_sets_the_descriptor_again_once_the_file_is_back_in_its_folder():
    """Inherited entries come from the folder a file is in: set in quarantine only, a System32 file came
    back with the quarantine's admin-only entries (seen live)."""
    _fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", [STEPS[-2]])
    line = next(line for line in undo.splitlines() if line.startswith("try {") and "Report 1 " in line)
    assert line.index("Move-Item -LiteralPath (Join-Path $Q '1') -Destination $p; Set-Dacl $p") > 0


def test_one_account_s_own_logon_shell_is_kept():
    """A Shell value in one account's own Winlogon key gives it its own shell (a kiosk user): moving the
    program leaves them no desktop."""
    kiosk = "C:\\Kiosk\\kiosk.exe"
    user = [{"m": "user_run", "k": "HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
             "n": "Shell", "c": kiosk}]  # fmt: skip
    plan = _plan_with(user, [_finding("persistence.unsigned_autorun", kiosk)], _facts)
    assert plan.steps == [] and any("logon shell" in n for n in plan.notes)


def test_an_account_cannot_shield_a_service_s_program_by_naming_it_its_shell():
    updater = "C:\\ProgramData\\Updater\\updater.exe"
    service_key = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Updater"  # pragma: allowlist secret
    entries = [{"m": "service", "k": service_key, "n": "Updater",
                "c": updater, "t": 16, "s": 2},
               {"m": "user_run", "k": "HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                "n": "Shell", "c": f'cmd.exe /c start explorer.exe & start "" "{updater}"'}]  # fmt: skip
    plan = _plan_with(entries, [_finding("persistence.unsigned_autorun", updater)], _facts)
    assert "quarantine" in [s["op"] for s in plan.steps] and "service_off" in [s["op"] for s in plan.steps]
    assert any("gets no desktop until its Shell value is fixed by hand" in n for n in plan.notes)


def test_a_kept_program_windows_protects_is_still_put_back_in_place():
    osk = "C:\\Windows\\System32\\osk.exe"
    shell = [{"m": "user_run", "k": "HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
              "n": "Shell", "c": osk}]  # fmt: skip
    plan = _plan_with(shell, [_finding("persistence.replaced_program", osk)],
                      lambda r: {**_facts(r), "protected": True} if r["t"] == "file" else _facts(r))  # fmt: skip
    assert [s["op"] for s in plan.steps] == ["sfc"]


def test_a_shared_folder_is_never_narrowed_only_for_a_program_that_moves_out_of_it():
    """Seen live on the DC: a planted program in the Public folder was quarantined and its Run value
    removed, and the plan also narrowed the Public folder itself (every user's by design)."""
    public = "C:\\Users\\Public"
    plan = _plan_with(ENTRIES, [_finding("persistence.unsigned_autorun", TOOL), _finding("persistence.hijackable_autorun", TOOL)],
                      lambda r: {**_facts(r), "sddl": USERS_MODIFY, "folder": r["p"] == public} if r["t"] == "file" else _facts(r))  # fmt: skip
    assert not [s for s in plan.steps if s["op"] == "acl" and s.get("path") == public]
    (moved,) = [s for s in plan.steps if s["op"] == "quarantine" and s["path"] == TOOL]
    assert len(moved["findings"]) == 2, "both findings settled by the move"


def test_folders_shared_by_design_are_never_narrowed():
    from src.posture.remediation.win_fix import _SHARED

    for shared in ("C:\\Users\\Public", "c:\\users\\public\\Documents", "C:\\ProgramData", "C:\\Windows\\Temp"):
        assert _SHARED.fullmatch(shared), shared
    for own in ("C:\\ProgramData\\Vendor", "C:\\Users\\Public\\Desktop", "C:\\Users\\Public\\Desktop\\x", "C:\\Tools",
                "C:\\Windows\\System32"):  # fmt: skip
        assert not _SHARED.fullmatch(own), own


def test_a_program_in_a_shared_folder_is_still_narrowed_the_folder_never():
    tool = "C:\\Users\\Public\\Documents\\tool.exe"
    run = [{"m": "run", "k": RUN_KEY, "n": "tool", "c": tool}]

    def facts(r):
        if r["t"] == "file":
            return {**_facts(r), "sddl": USERS_MODIFY, "folder": r["p"] != tool, "sig": "Valid"}
        return {"ok": True, "exists": True, "kind": "String", "data": _b64(tool)}

    plan = _plan_with(run, [_finding("persistence.hijackable_autorun", tool)], facts)
    assert [s["path"] for s in plan.steps if s["op"] == "acl"] == [tool]
    assert any("every user may write by design" in n for n in plan.notes)


def test_a_writable_program_s_own_folder_is_narrowed_too():
    tool = "C:\\Tools\\agent.exe"
    run = [{"m": "run", "k": RUN_KEY, "n": "agent", "c": tool}]

    def facts(r):
        if r["t"] == "file":
            return {**_facts(r), "sddl": USERS_MODIFY, "folder": r["p"] != tool, "sig": "Valid"}
        return {"ok": True, "exists": True, "kind": "String", "data": _b64(tool)}

    plan = _plan_with(run, [_finding("persistence.hijackable_autorun", tool)], facts)
    assert [s["path"] for s in plan.steps if s["op"] == "acl"] == [tool, "C:\\Tools"]


def test_a_shared_folder_in_the_path_is_named_as_such():
    entries = [{"m": "path", "k": "environment", "n": "Path", "d": "C:\\ProgramData"}]

    def facts(r):
        return {**_facts(r), "exists": True, "folder": True, "sddl": USERS_MODIFY} if r["t"] == "file" else _facts(r)

    plan = _plan_with(entries, [_finding("persistence.hijackable_autorun", "C:\\ProgramData")], facts)
    assert any("take it out of the machine PATH" in n for n in plan.notes)


def test_a_task_is_asked_for_and_disabled_in_its_own_folder():
    # the collector records the scheduler's path, name included ("\\LabTask"); Get-ScheduledTask and
    # Disable-ScheduledTask take the folder ("\\") and the name: given the full path, every task read as gone
    asked = []

    def facts(request):
        asked.append(request)
        return _facts(request)

    plan = _plan([_finding("persistence.unsigned_autorun", TOOL)], facts)
    assert {"t": "task", "p": "\\", "n": "LabTask"} in [
        {k: r[k] for k in ("t", "p", "n")} for r in asked if r["t"] == "task"
    ]
    task = next(s for s in win_fix._merge(plan.steps) if s["op"] == "task_off")
    assert (task["path"], task["name"]) == ("\\", "LabTask")
    fix, undo = scripts("plan-x", "dc01", win_fix._merge(plan.steps))
    folder, name = (base64.b64encode(v.encode()).decode() for v in ("\\", "LabTask"))
    assert f"$tp = (T '{folder}'); $tn = (T '{name}'); Disable-ScheduledTask -TaskPath $tp -TaskName $tn" in fix
    assert (
        f"$tp = (T '{folder}'); $tn = (T '{name}'); " in undo
        and "Enable-ScheduledTask -TaskPath $tp -TaskName $tn" in undo
    )


def test_a_task_folder_is_the_scheduler_path_without_the_name():
    assert win_fix.task_folder("\\LabTask", "LabTask") == "\\"
    assert win_fix.task_folder("\\Microsoft\\Windows\\Lab\\Run", "Run") == "\\Microsoft\\Windows\\Lab\\"
    assert win_fix.task_folder("\\Lab\\Lab", "Lab") == "\\Lab\\"
    assert win_fix.task_folder("\\Lab\\it's [x64]", "it's [x64]") == "\\Lab\\"
    # no guessing: a path that does not end with the name names no task posture can find
    for path, name in (("\\LabLab", "Lab"), ("\\A\\B", "C"), ("\\Lab\\", "Other"), ("\\Lab", ""), ("Lab", "Lab")):
        assert win_fix.task_folder(path, name) is None, (path, name)


def test_the_approver_sees_which_task_is_disabled():
    step = {"op": "task_off", "path": "\\Vendor\\", "name": "Updater", "enabled": True, "findings": ["f"]}
    assert win_fix._rule(step) == "task_off \\Vendor\\Updater"
    assert win_fix._rule({"op": "quarantine", "path": TOOL, "findings": ["f"]}) == f"quarantine {TOOL}"


def test_a_task_gone_is_named_by_its_full_path():
    def facts(request):
        return {"ok": True, "exists": False} if request["t"] == "task" else _facts(request)

    plan = _plan([_finding("persistence.unsigned_autorun", TOOL)], facts)
    assert any(n.startswith("\\LabTask: no longer there") for n in plan.notes), plan.notes


def test_a_narrowed_folder_lists_each_entry_once():
    """dc2022, 2026-12-03 (C:\\LabApps): Users' inherited read and their own modify, narrowed to read,
    were the same entry twice."""
    from src.posture.remediation import win_acl

    sddl = "O:BAD:AI(A;OICI;0x1301bf;;;BU)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)"
    new = win_acl.narrowed(sddl, "file", frozenset(), None)
    assert new.count(";;;BU)") == 1 and "(A;OICI;0x1200a9;;;BU)" in new, new


def test_an_entry_cleaned_since_the_scan_is_not_turned_off():
    """PR 70 review: the finding is from the last scan; the entry, as the host has it now, runs a plain
    program. Turning it off would stop a working task."""
    task = {"m": "task", "k": "\\LabEncoded", "n": "LabEncoded", "s": True, "c": "C:\\Windows\\System32\\whoami.exe"}
    plan = _plan_with([task], [_finding("persistence.encoded_autorun", "\\LabEncoded\\LabEncoded")],
                      lambda r: {"ok": True, "exists": True, "enabled": True} if r["t"] == "task" else _facts(r))  # fmt: skip
    assert plan.steps == [] and any("no longer runs an encoded command" in n for n in plan.notes), plan.notes


def test_an_entry_that_hides_its_code_is_turned_off():
    """dc2022, 2026-12-03: LabEncoded (powershell -EncodedCommand, as SYSTEM) was only an info lead."""
    task = {"m": "task", "k": "\\LabEncoded", "n": "LabEncoded", "s": True,
            "c": "powershell.exe -NoProfile -EncodedCommand ZQBjAGgAbwAgAGgAaQA="}  # fmt: skip  # pragma: allowlist secret
    plan = _plan_with([task], [_finding("persistence.encoded_autorun", "\\LabEncoded\\LabEncoded")],
                      lambda r: {"ok": True, "exists": True, "enabled": True} if r["t"] == "task" else _facts(r))  # fmt: skip
    assert [(s["op"], s.get("name")) for s in plan.steps] == [("task_off", "LabEncoded")], (plan.steps, plan.notes)
