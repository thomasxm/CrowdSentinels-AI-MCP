"""The Windows security-configuration behaviour checks (src/posture/scanners/windows_hardening.py):
each rule judged on the registry property it names, from synthetic reads only."""

from __future__ import annotations

from src.posture.scanners import hardeningkitty as hk
from src.posture.scanners import windows_hardening as wh

HOST = "host-1"

# canonical (path, item) for each value, lower-cased as the reads dict is keyed
TS = (r"system\currentcontrolset\control\terminal server", "fdenytsconnections")
UA = (r"system\currentcontrolset\control\terminal server\winstations\rdp-tcp", "userauthentication")
SL = (r"system\currentcontrolset\control\terminal server\winstations\rdp-tcp", "securitylayer")
AAL = (r"software\microsoft\windows nt\currentversion\winlogon", "autoadminlogon")
PW = (r"software\microsoft\windows nt\currentversion\winlogon", "defaultpassword")
NAU = (r"software\policies\microsoft\windows\windowsupdate\au", "noautoupdate")
WU = (r"system\currentcontrolset\services\wuauserv", "start")
USO = (r"system\currentcontrolset\services\usosvc", "start")


def _value(data: object) -> hk.Read:
    return hk.Read("value", data)


def _missing(key_missing: bool = False) -> hk.Read:
    return hk.Read("missing", key_missing=key_missing)


def _unreadable() -> hk.Read:
    return hk.Read("unreadable")


def _ids(findings: list[dict]) -> set[str]:
    return {f["rule"]["id"] for f in findings}


def _one(findings: list[dict], rule_id: str) -> dict:
    [found] = [f for f in findings if f["rule"]["id"] == rule_id]
    return found


# -- RDP ---------------------------------------------------------------------------------------


def test_rdp_fires_when_nla_off() -> None:
    reads = {TS: _value(0), UA: _value(0), SL: _value(1)}
    findings, undetermined = wh.judge(HOST, reads)
    found = _one(findings, "windows.rdp_weak_authentication")
    assert found["rule"]["severity"] == "high"
    assert "Network Level Authentication is off" in found["title"]
    assert "windows.rdp_weak_authentication" not in undetermined


def test_rdp_fires_when_no_tls() -> None:
    reads = {TS: _value(0), UA: _value(1), SL: _value(0)}
    findings, _ = wh.judge(HOST, reads)
    assert "TLS" in _one(findings, "windows.rdp_weak_authentication")["title"]


def test_rdp_silent_when_strongly_authenticated() -> None:
    reads = {TS: _value(0), UA: _value(1), SL: _value(2)}
    findings, undetermined = wh.judge(HOST, reads)
    assert "windows.rdp_weak_authentication" not in _ids(findings)
    assert "windows.rdp_weak_authentication" not in undetermined


def test_rdp_silent_when_disabled() -> None:
    reads = {TS: _value(1), UA: _value(0), SL: _value(0)}  # RDP off: the weak sublayers do not matter
    findings, undetermined = wh.judge(HOST, reads)
    assert "windows.rdp_weak_authentication" not in _ids(findings)
    assert "windows.rdp_weak_authentication" not in undetermined


def test_rdp_undetermined_when_enable_state_unreadable() -> None:
    reads = {TS: _unreadable(), UA: _value(0), SL: _value(0)}
    findings, undetermined = wh.judge(HOST, reads)
    assert "windows.rdp_weak_authentication" not in _ids(findings)
    assert "windows.rdp_weak_authentication" in undetermined


def test_rdp_missing_sublayers_are_secure_default() -> None:
    reads = {TS: _value(0), UA: _missing(), SL: _missing()}  # not set == Windows' secure default
    findings, undetermined = wh.judge(HOST, reads)
    assert "windows.rdp_weak_authentication" not in _ids(findings)
    assert "windows.rdp_weak_authentication" not in undetermined


# -- autologon ---------------------------------------------------------------------------------


def test_autologon_fires_with_stored_password() -> None:
    reads = {AAL: _value("1"), PW: _value("hunter2-secret")}
    findings, _ = wh.judge(HOST, reads)
    found = _one(findings, "windows.autologon_password_stored")
    assert found["rule"]["severity"] == "high"
    assert "hunter2-secret" not in found["title"]  # the secret is never echoed


def test_defaultpassword_query_is_redacted() -> None:
    # the collector is told to report only that this value is set, never the cleartext password
    pw = [q for q in wh.QUERIES if q["i"] == "DefaultPassword"]
    assert pw and pw[0].get("redact") is True


def test_autologon_fires_on_the_redacted_marker() -> None:
    # the collector sends a redaction marker for a set DefaultPassword; presence is all the rule needs
    findings, _ = wh.judge(HOST, {AAL: _value("1"), PW: _value("***")})
    assert "windows.autologon_password_stored" in _ids(findings)


def test_autologon_fires_with_dword_flag() -> None:
    reads = {AAL: _value(1), PW: _value("x")}
    findings, _ = wh.judge(HOST, reads)
    assert "windows.autologon_password_stored" in _ids(findings)


def test_autologon_silent_without_password() -> None:
    reads = {AAL: _value("1"), PW: _missing()}
    findings, _ = wh.judge(HOST, reads)
    assert "windows.autologon_password_stored" not in _ids(findings)


def test_autologon_silent_when_off() -> None:
    reads = {AAL: _value("0"), PW: _value("x")}
    findings, _ = wh.judge(HOST, reads)
    assert "windows.autologon_password_stored" not in _ids(findings)


def test_autologon_undetermined_when_unreadable() -> None:
    reads = {AAL: _unreadable(), PW: _unreadable()}
    _, undetermined = wh.judge(HOST, reads)
    assert "windows.autologon_password_stored" in undetermined


# -- Windows Update ----------------------------------------------------------------------------


def test_update_fires_on_policy() -> None:
    reads = {NAU: _value(1), WU: _value(3), USO: _value(2)}
    findings, _ = wh.judge(HOST, reads)
    assert "policy" in _one(findings, "windows.update_mechanism_disabled")["title"]


def test_update_fires_on_disabled_service() -> None:
    reads = {NAU: _value(0), WU: _value(4), USO: _value(2)}
    findings, _ = wh.judge(HOST, reads)
    assert "Windows Update service is disabled" in _one(findings, "windows.update_mechanism_disabled")["title"]


def test_update_silent_when_enabled() -> None:
    reads = {NAU: _value(0), WU: _value(3), USO: _value(2)}
    findings, undetermined = wh.judge(HOST, reads)
    assert "windows.update_mechanism_disabled" not in _ids(findings)
    assert "windows.update_mechanism_disabled" not in undetermined


def test_update_undetermined_when_all_unreadable() -> None:
    reads = {NAU: _unreadable(), WU: _unreadable(), USO: _unreadable()}
    _, undetermined = wh.judge(HOST, reads)
    assert "windows.update_mechanism_disabled" in undetermined


def test_update_undetermined_when_one_value_unreadable() -> None:
    # a single unreadable value could be the disabled one, so the host is not passed as secure
    reads = {NAU: _value(0), WU: _unreadable(), USO: _value(2)}
    findings, undetermined = wh.judge(HOST, reads)
    assert "windows.update_mechanism_disabled" not in _ids(findings)
    assert "windows.update_mechanism_disabled" in undetermined


# -- whole host --------------------------------------------------------------------------------


def test_clean_host_is_silent_and_complete() -> None:
    reads = {
        TS: _value(1),
        UA: _value(1),
        SL: _value(2),
        AAL: _value("0"),
        PW: _missing(),
        NAU: _value(0),
        WU: _value(3),
        USO: _value(2),
    }
    findings, undetermined = wh.judge(HOST, reads)
    assert findings == []
    assert undetermined == []


def test_weak_host_fires_every_rule() -> None:
    reads = {
        TS: _value(0),
        UA: _value(0),
        SL: _value(0),
        AAL: _value("1"),
        PW: _value("stored"),
        NAU: _value(1),
        WU: _value(4),
        USO: _value(4),
    }
    findings, undetermined = wh.judge(HOST, reads)
    assert _ids(findings) == set(wh.RULES)
    assert undetermined == []


def test_empty_reads_leaves_every_rule_undetermined() -> None:
    findings, undetermined = wh.judge(HOST, {})
    assert findings == []
    assert set(undetermined) == set(wh.RULES)


def test_every_rule_has_metadata() -> None:
    for rule_id, (_id, _check) in zip([r for r, _ in wh._CHECKS], wh._CHECKS):
        assert rule_id in wh.RULES
    for meta in wh.RULES.values():
        assert meta["severity"] in ("critical", "high", "medium", "low", "info")
        assert meta["name"]
