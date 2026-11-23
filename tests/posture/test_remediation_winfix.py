"""Windows host fixes (src/posture/remediation/win_fix.py, win_fix_script.py, win_acl.py): from the
autostart check's findings to an approved PowerShell plan that disables the entries that start a
program, moves the program aside or has Windows put its own copy back, and takes write away from
accounts that are not administrators; every change with an undo.

The generated PowerShell is parsed with pwsh's own parser here (skipped where pwsh is missing),
and each hostile value is shown to stay one string."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess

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
    assert (
        fix.count("\ntry { $") + fix.count("\ntry { Disable") == len(STEPS) - 0 or fix.count("try {") == len(STEPS) + 1
    )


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
    {"m": "task", "k": "\\", "n": "LabTask", "c": f"{TOOL} /x", "s": True},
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
                "sddl": USERS_MODIFY, "protected": request["p"].lower().endswith("sethc.exe"), "sig": "NotSigned"}  # fmt: skip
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
    if kind == "task":
        return {"ok": True, "exists": True, "enabled": True}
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
    assert [s["path"] for s in narrowed] == [TOOL, "C:\\Users\\Public"]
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
                      lambda r: {**_facts(r), "protected": True} if r["t"] == "file" else _facts(r))  # fmt: skip
    assert [s["op"] for s in plan.steps] == ["sfc"]


def test_a_file_valid_to_an_administrator_is_left_alone():
    plan = _plan_with(ENTRIES, [_finding("persistence.unsigned_autorun", TOOL)],
                      lambda r: {**_facts(r), "sig": "Valid"} if r["t"] == "file" else _facts(r))  # fmt: skip
    assert plan.steps == [] and any("valid when an administrator reads it" in n for n in plan.notes)


def test_a_list_value_never_loses_its_last_program_and_a_multi_string_only_its_element():
    only = [{"m": "winlogon", "k": WINLOGON, "n": "Userinit", "c": f"{TOOL},"}]
    plan = _plan_with(only, [_finding("persistence.unsigned_autorun", TOOL)],
                      lambda r: {**_facts(r), "data": _b64(f"{TOOL},")} if r["t"] == "value" else _facts(r))  # fmt: skip
    assert [s["op"] for s in plan.steps] == ["quarantine"] and any("is all it lists" in n for n in plan.notes)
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
        "18.6.18.1", "Cat", "Cipher order", "SOFTWARE\\Policies\\x", "Functions", "", "TLS_RSA_", "notcontains", "high"
    )
    caption = Check("2.3.7.4", "Cat", "Caption", "SOFTWARE\\x", "LegalNoticeCaption", "", "", "!=", "low")
    assert value_of(order) is None and value_of(caption) is None


def test_the_undo_acts_only_on_what_the_fix_recorded():
    _fix, undo = scripts("plan-20261123T000000Z-0000abcd", "h1", STEPS)
    for line in undo.splitlines():
        if line.startswith("try {"):
            assert "(Left " in line, line[:80]
