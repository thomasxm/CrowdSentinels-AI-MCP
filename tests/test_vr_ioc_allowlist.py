"""Red #3 — Velociraptor benign allowlist in SmartExtractor.

Bulk enumeration tools (autoruns/amcache/scheduled_tasks/netstat) auto-captured every
row as an IoC, flooding the investigation with 1000+ signed Microsoft/Amazon entries.
Signature-trusted rows now contribute no file/hash/registry/service/command/process IoCs,
and OS-internal noise values are dropped — while malicious/untrusted rows are still kept.
"""

from src.storage.models import IoCType
from src.storage.smart_extractor import SmartExtractor


def _vals(iocs, ioc_type):
    return {i.value for i in iocs if i.type == ioc_type}


def test_trusted_microsoft_autoruns_row_is_suppressed():
    ex = SmartExtractor()
    trusted = {
        "Signer": "(Verified) Microsoft Windows",
        "Image Path": "c:\\windows\\system32\\ajrouter.dll",
        "SHA-1": "4BEB780E480A3F4808390F863D2E4801CBDBB155",
        "Entry Location": "HKLM\\System\\CurrentControlSet\\Services",
        "Launch String": "%SystemRoot%\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p",
    }
    iocs = ex.extract_iocs_from_velociraptor({"events": [trusted]}, artifact="Windows.Sysinternals.Autoruns")
    assert _vals(iocs, IoCType.FILE_PATH) == set()
    assert _vals(iocs, IoCType.HASH) == set()
    assert _vals(iocs, IoCType.COMMANDLINE) == set()
    assert _vals(iocs, IoCType.REGISTRY_KEY) == set()


def test_untrusted_malicious_autostart_is_kept():
    ex = SmartExtractor()
    evil = {
        "Signer": "",  # unsigned / unverified
        "Image Path": "c:\\users\\public\\evil.exe",
        "SHA-1": "1111111111111111111111111111111111111111",
    }
    iocs = ex.extract_iocs_from_velociraptor({"events": [evil]}, artifact="Windows.Sysinternals.Autoruns")
    assert "c:\\users\\public\\evil.exe" in _vals(iocs, IoCType.FILE_PATH)
    assert "1111111111111111111111111111111111111111" in _vals(iocs, IoCType.HASH)


def test_masquerading_company_on_nonsystem_path_not_trusted():
    # Company says Microsoft but the binary lives in a user dir and is unsigned -> NOT trusted,
    # so its IoCs are still captured (defeats metadata-only masquerading, T1036).
    ex = SmartExtractor()
    row = {"Company": "Microsoft Corporation", "OSPath": "c:\\users\\public\\notsvc.exe"}
    assert SmartExtractor._vr_row_is_trusted(row) is False
    iocs = ex.extract_iocs_from_velociraptor({"events": [row]}, artifact="Windows.System.Pslist")
    assert "c:\\users\\public\\notsvc.exe" in _vals(iocs, IoCType.FILE_PATH)


def test_svchost_servicehost_commandline_is_noise():
    ex = SmartExtractor()
    row = {"CommandLine": "%SystemRoot%\\system32\\svchost.exe -k netsvcs -p"}
    iocs = ex.extract_iocs_from_velociraptor({"events": [row]})
    assert _vals(iocs, IoCType.COMMANDLINE) == set()


def test_clsid_registry_value_is_noise():
    ex = SmartExtractor()
    row = {"Entry Location": "HKCR\\CLSID\\{61BCD1B9-340C-40EC-9D41-D7F1C0632F05}"}
    iocs = ex.extract_iocs_from_velociraptor({"events": [row]}, artifact="Windows.Sysinternals.Autoruns")
    assert _vals(iocs, IoCType.REGISTRY_KEY) == set()


def test_trusted_row_still_yields_network_ioc():
    # A signed svchost talking to an external IP: suppress the process, keep the IP.
    ex = SmartExtractor()
    row = {
        "Name": "svchost.exe",
        "Exe": "c:\\windows\\system32\\svchost.exe",
        "Authenticode": {"Trusted": "trusted"},
        "Raddr": "203.0.113.50",
    }
    iocs = ex.extract_iocs_from_velociraptor({"events": [row]}, artifact="Windows.Network.Netstat")
    assert "203.0.113.50" in _vals(iocs, IoCType.IP)
    assert _vals(iocs, IoCType.PROCESS) == set()


def test_amcache_signed_system_binary_suppressed_by_publisher_and_path():
    ex = SmartExtractor()
    row = {
        "EntryName": "svchost.exe",
        "EntryPath": "c:\\windows\\system32\\svchost.exe",
        "SHA1": "5d9fc8971e5015d7d2aa4a423fff1f8815ee5222",
        "Publisher": "Microsoft Corporation",
    }
    iocs = ex.extract_iocs_from_velociraptor({"events": [row]}, artifact="Windows.Forensics.Amcache")
    assert _vals(iocs, IoCType.HASH) == set()
    assert _vals(iocs, IoCType.FILE_PATH) == set()


# ---------------------------------------------------------------------------
# Red #3 (pslist extension) — kernel threads + core OS daemons are suppressed,
# but shells/interpreters/tools are kept (attacker tooling still captured).
# ---------------------------------------------------------------------------


def test_pslist_kernel_threads_and_daemons_suppressed():
    ex = SmartExtractor()
    rows = [
        {"Name": "kworker/0:1-events"},
        {"Name": "ksoftirqd/0"},
        {"Name": "systemd"},
        {"Name": "systemd-resolve"},
        {"Name": "/usr/lib/systemd/systemd"},   # path form -> basename daemon match
        {"Name": "cron"},
        {"Name": "bash"},                        # KEPT — attacker-usable
        {"Name": "base64"},                      # KEPT
        {"Name": "/tmp/.cache/payload"},         # KEPT — suspicious
    ]
    iocs = ex.extract_iocs_from_velociraptor({"events": rows}, artifact="Linux.Sys.Pslist")
    procs = _vals(iocs, IoCType.PROCESS)
    assert "bash" in procs and "base64" in procs
    assert not ({"kworker/0:1-events", "ksoftirqd/0", "systemd", "systemd-resolve", "cron"} & procs)
    assert "/usr/lib/systemd/systemd" not in procs
