"""Benign-by-location de-noise is for BULK artifacts, not live-state enumerations.

Regression: the shimcache flood filter (_vr_row_is_system_binary) suppressed any VR
row whose binary sits in a system dir. Applied uniformly it also dropped LIVE pslist
processes — so a running `powershell.exe -EncodedCommand` in System32 produced no
PROCESS IoC. Live pslist/netstat rows must survive location de-noise; bulk shimcache
rows must still be trimmed.
"""
from src.storage.models import IoCType
from src.storage.smart_extractor import SmartExtractor


def _types(iocs):
    return {i.type for i in iocs}


def test_live_pslist_system32_process_is_kept():
    ex = SmartExtractor()
    results = {"events": [{
        "Name": "powershell.exe",
        "Exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell -EncodedCommand ZQBjAGgAbwA",
        "Username": "CORP\\jdoe",
        "Pid": 1234,
    }]}
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_pslist")
    assert IoCType.PROCESS in _types(iocs), "live system-path process must not be location-denoised"
    assert IoCType.COMMANDLINE in _types(iocs)


def test_live_netstat_system_process_is_kept():
    ex = SmartExtractor()
    results = {"events": [{
        "Exe": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
        "Raddr": "10.50.1.99",
        "Name": "MsMpEng.exe",
    }]}
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_netstat")
    assert IoCType.PROCESS in _types(iocs)
    assert any(i.type == IoCType.IP and i.value == "10.50.1.99" for i in iocs)


def test_bulk_shimcache_system32_binary_still_denoised():
    ex = SmartExtractor()
    results = {"events": [{
        "Path": "C:\\Windows\\System32\\notepad.exe",
        "ModificationTime": "2026-07-04T10:00:00Z",
    }]}
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_shimcache")
    assert IoCType.FILE_PATH not in _types(iocs), "system-path shimcache row must still be trimmed"
