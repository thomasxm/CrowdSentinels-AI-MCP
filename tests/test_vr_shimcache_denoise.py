"""Red #3 (signature-less bulk artifacts) — shimcache path allowlist + per-artifact IoC cap.

shimcache rows carry no Signer/Authenticode/Company field, so _vr_row_is_trusted can never
suppress them and every OS-binary path floods the case (a live sweep captured 1000+ file_path
IoCs from one velociraptor_shimcache call). Fix: suppress file/registry/etc. IoCs for rows in a
genuine system-BINARY directory (benign-by-location), keep attacker staging dirs, and backstop
any residual flood with a per-artifact cap.
"""

from src.storage.models import IoCType
from src.storage.smart_extractor import _VR_MAX_IOCS_PER_ARTIFACT, SmartExtractor

SHIMCACHE = "Windows.Registry.AppCompatCache"


def _file_paths(iocs):
    return {i.value for i in iocs if i.type == IoCType.FILE_PATH}


def test_row_is_system_binary_helper_scopes_are_narrow():
    is_sysbin = SmartExtractor._vr_row_is_system_binary
    # genuine system-binary dirs -> benign-by-location
    assert is_sysbin({"Path": "c:\\windows\\system32\\svchost.exe"}) is True
    assert is_sysbin({"Path": "c:\\windows\\syswow64\\ntdll.dll"}) is True
    assert is_sysbin({"Path": "c:\\program files\\x\\y.exe"}) is True
    assert is_sysbin({"Path": "/usr/bin/python3"}) is True
    # attacker staging locations are NOT treated as benign
    assert is_sysbin({"Path": "c:\\programdata\\microsoft\\x.exe"}) is False
    assert is_sysbin({"Path": "c:\\windows\\temp\\9ea5.ps1"}) is False
    assert is_sysbin({"Path": "c:\\users\\public\\evil.exe"}) is False
    assert is_sysbin({"Path": ""}) is False


def test_shimcache_system_binary_paths_suppressed():
    ex = SmartExtractor()
    rows = [
        {"Path": "c:\\windows\\system32\\svchost.exe"},
        {"Path": "c:\\windows\\syswow64\\ntdll.dll"},
        {"Path": "c:\\program files\\internet explorer\\iexplore.exe"},
    ]
    iocs = ex.extract_iocs_from_velociraptor({"events": rows}, artifact=SHIMCACHE)
    assert _file_paths(iocs) == set(), "system-binary shimcache paths must be de-noised"


def test_shimcache_attacker_staging_paths_kept():
    ex = SmartExtractor()
    rows = [
        {"Path": "c:\\programdata\\microsoft\\windows\\caches\\sysupdate\\src\\sys_info.js"},
        {"Path": "c:\\windows\\temp\\9ea55947817c416a96de6f30898345b4.ps1"},
        {"Path": "c:\\users\\administrator\\appdata\\local\\temp\\evil.exe"},
    ]
    kept = _file_paths(ex.extract_iocs_from_velociraptor({"events": rows}, artifact=SHIMCACHE))
    assert any("programdata" in p for p in kept), kept
    assert any("temp\\9ea5" in p for p in kept), kept
    assert any("evil.exe" in p for p in kept), kept


def test_per_artifact_cap_backstops_residual_flood():
    ex = SmartExtractor()
    # 400 distinct attacker-path binaries (all in a KEPT location) -> would flood without the cap
    rows = [{"Path": f"c:\\users\\victim\\appdata\\local\\evil{i}.exe"} for i in range(400)]
    iocs = ex.extract_iocs_from_velociraptor({"events": rows}, artifact=SHIMCACHE)
    # without the cap this would be 400 (max_iocs default is 1000); the VR cap holds it at <= 300
    assert len(iocs) <= _VR_MAX_IOCS_PER_ARTIFACT
    assert len(iocs) < 400
