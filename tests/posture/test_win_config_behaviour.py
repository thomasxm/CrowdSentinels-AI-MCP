"""Fixes for the Windows security-config behaviour findings (src/posture/remediation/
win_config_behaviour.py): the right registry steps from synthetic findings and facts, and the
guidance route for them."""

from __future__ import annotations

import base64

from src.posture.remediation import guidance_windows
from src.posture.remediation import win_config_behaviour as wcb

RDP = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"
WINLOGON = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
WUAU = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU"  # pragma: allowlist secret
WUAUSERV = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\wuauserv"  # pragma: allowlist secret


def _finding(rule_id: str, fp: str = "fp0") -> dict:
    return {"rule": {"id": rule_id}, "posture": {"fingerprint": fp}}


def _fact(kind: str | None = None, data: str | None = None, exists: bool = True, ok: bool = True,
          why: str | None = None) -> dict:  # fmt: skip
    if not ok:
        return {"ok": False, "why": why or "no answer"}
    if not exists:
        return {"ok": True, "exists": False}
    return {"ok": True, "exists": True, "kind": kind, "data": base64.b64encode(str(data).encode()).decode()}


def _plan(findings: list[dict], facts_by_target: dict[tuple[str, str], dict]) -> tuple[list[dict], list[str]]:
    """Build intents + facts answers in request order, then the steps."""
    notes: list[str] = []
    intents, requests = wcb.intents(findings, [], notes)
    answers = [facts_by_target.get((r["k"], r["n"]), {"ok": True, "exists": False}) for r in requests]
    return wcb.steps(intents, answers, notes), notes


def test_rdp_sets_nla_and_tls_when_weak() -> None:
    steps, _ = _plan([_finding("windows.rdp_weak_authentication")],
                     {(RDP, "UserAuthentication"): _fact("DWord", "0"), (RDP, "SecurityLayer"): _fact("DWord", "0")})  # fmt: skip
    by = {s["value"]: s for s in steps}
    assert base64.b64decode(by["UserAuthentication"]["new"]).decode() == "1"
    assert base64.b64decode(by["SecurityLayer"]["new"]).decode() == "2"
    assert all(s["op"] == "reg_set" and s["old_exists"] and s["old_kind"] == "DWord" for s in steps)


def test_rdp_skips_values_already_secure() -> None:
    steps, _ = _plan([_finding("windows.rdp_weak_authentication")],
                     {(RDP, "UserAuthentication"): _fact("DWord", "1"), (RDP, "SecurityLayer"): _fact("DWord", "2")})  # fmt: skip
    assert steps == []  # NLA on, TLS required: nothing to write


def test_autologon_turns_off_and_never_touches_password() -> None:
    steps, _ = _plan(
        [_finding("windows.autologon_password_stored")], {(WINLOGON, "AutoAdminLogon"): _fact("String", "1")}
    )
    assert len(steps) == 1
    s = steps[0]
    assert s["value"] == "AutoAdminLogon" and base64.b64decode(s["new"]).decode() == "0"
    assert all(step["value"] != "DefaultPassword" for step in steps)  # the secret is left to a person


def test_update_reenables_only_disabled_parts() -> None:
    steps, _ = _plan([_finding("windows.update_mechanism_disabled")],
                     {(WUAU, "NoAutoUpdate"): _fact("DWord", "1"), (WUAUSERV, "Start"): _fact("DWord", "4")})  # fmt: skip
    vals = {s["value"]: base64.b64decode(s["new"]).decode() for s in steps}
    assert vals == {"NoAutoUpdate": "0", "Start": "3"}  # UsoSvc was absent (secure), so no step for it


def test_unreadable_value_is_noted_not_written() -> None:
    steps, notes = _plan([_finding("windows.rdp_weak_authentication")],
                         {(RDP, "UserAuthentication"): _fact(ok=False, why="denied"),
                          (RDP, "SecurityLayer"): _fact(ok=False, why="denied")})  # fmt: skip
    assert steps == [] and any("not read" in n and "denied" in n for n in notes)


def test_two_findings_one_value_make_one_step() -> None:
    steps, _ = _plan([_finding("windows.rdp_weak_authentication", "fpA"),
                      _finding("windows.rdp_weak_authentication", "fpB")],
                     {(RDP, "UserAuthentication"): _fact("DWord", "0"), (RDP, "SecurityLayer"): _fact("DWord", "0")})  # fmt: skip
    ua = [s for s in steps if s["value"] == "UserAuthentication"]
    assert len(ua) == 1 and sorted(ua[0]["findings"]) == ["fpA", "fpB"]


def test_requests_are_deduplicated() -> None:
    notes: list[str] = []
    _intents, requests = wcb.intents(
        [_finding("windows.rdp_weak_authentication", "a"), _finding("windows.rdp_weak_authentication", "b")], [], notes
    )
    keys = [(r["k"], r["n"]) for r in requests]
    assert len(keys) == len(set(keys))  # each value asked once


def test_every_rule_has_a_fix_and_guidance() -> None:
    for rule_id in wcb.RULES:
        assert rule_id in wcb.GUIDANCE
        change, commands, layer, why = guidance_windows.route(_finding(rule_id))
        assert layer == "config" and why is None and change


def test_value_kind_posture_cannot_write_is_noted() -> None:
    steps, notes = _plan([_finding("windows.update_mechanism_disabled")], {(WUAU, "NoAutoUpdate"): _fact("None", "")})
    assert steps == [] and any("cannot write back" in n for n in notes)
