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
    results = {
        "events": [
            {
                "Name": "powershell.exe",
                "Exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell -EncodedCommand ZQBjAGgAbwA",
                "Username": "CORP\\jdoe",
                "Pid": 1234,
            }
        ]
    }
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_pslist")
    assert IoCType.PROCESS in _types(iocs), "live system-path process must not be location-denoised"
    assert IoCType.COMMANDLINE in _types(iocs)


def test_live_netstat_system_process_is_kept():
    ex = SmartExtractor()
    results = {
        "events": [
            {
                "Exe": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
                "Raddr": "10.50.1.99",
                "Name": "MsMpEng.exe",
            }
        ]
    }
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_netstat")
    assert IoCType.PROCESS in _types(iocs)
    assert any(i.type == IoCType.IP and i.value == "10.50.1.99" for i in iocs)


def test_live_pslist_authenticode_trusted_process_is_kept():
    # Real pslist rows carry Authenticode.Trusted; most live processes are TRUSTED. The
    # signature filter must NOT drop them on live state, or a running (signed) powershell
    # -EncodedCommand disappears. (Live range: 76 rows -> 1 IoC before this fix.)
    ex = SmartExtractor()
    results = {
        "events": [
            {
                "Name": "powershell.exe",
                "Exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell -EncodedCommand ZQBjAGgAbwA",
                "Username": "CORP\\jdoe",
                "Authenticode": {"Trusted": "trusted"},
                "Pid": 4242,
            }
        ]
    }
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_pslist")
    assert IoCType.PROCESS in _types(iocs), "a TRUSTED live process must still surface on pslist"
    assert IoCType.COMMANDLINE in _types(iocs)


def test_bulk_trusted_row_still_denoised():
    # The same Authenticode-trusted row on a BULK artifact (autoruns) is still suppressed.
    ex = SmartExtractor()
    results = {
        "events": [
            {
                "Name": "svchost.exe",
                "Image Path": "C:\\Windows\\System32\\svchost.exe",
                "Launch String": "svchost.exe -k netsvcs",
                "Signer": "(Verified) Microsoft Windows",
            }
        ]
    }
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_autoruns")
    assert IoCType.PROCESS not in _types(iocs), "trusted bulk-artifact row must still be trimmed"


def test_bulk_shimcache_system32_binary_still_denoised():
    ex = SmartExtractor()
    results = {
        "events": [
            {
                "Path": "C:\\Windows\\System32\\notepad.exe",
                "ModificationTime": "2026-07-04T10:00:00Z",
            }
        ]
    }
    iocs = ex.extract_iocs_from_velociraptor(results, "velociraptor_shimcache")
    assert IoCType.FILE_PATH not in _types(iocs), "system-path shimcache row must still be trimmed"
