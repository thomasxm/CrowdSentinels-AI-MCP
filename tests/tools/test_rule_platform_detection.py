"""Unit tests for suggest_rules_for_data platform classification.

Regression: it only read host.os.platform, but winlogbeat populates the ECS field
host.os.type (and sometimes host.os.family), so Windows winlogbeat data classified as
'unknown' and no detection rules were suggested.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.tools.rule_management import _detect_platform_from_source


def test_winlogbeat_os_type_classifies_windows():
    # The exact shape that previously returned 'unknown': host.os.type set, host.os.platform absent.
    assert _detect_platform_from_source({"host": {"os": {"type": "windows"}}}) == "windows"


def test_os_family_and_legacy_platform_classify():
    assert _detect_platform_from_source({"host": {"os": {"family": "windows"}}}) == "windows"
    assert _detect_platform_from_source({"host": {"os": {"platform": "windows"}}}) == "windows"


def test_case_is_normalized_lowercase():
    assert _detect_platform_from_source({"host": {"os": {"type": "Windows"}}}) == "windows"


def test_linux_classifies():
    assert _detect_platform_from_source({"host": {"os": {"type": "linux"}}}) == "linux"


def test_fallback_signals_when_os_absent():
    # Sparse docs (e.g. raw EVTX) with no host.os.* still classify via agent/module/winlog.
    assert _detect_platform_from_source({"agent": {"type": "winlogbeat"}}) == "windows"
    assert _detect_platform_from_source({"event": {"module": "sysmon"}}) == "windows"
    assert _detect_platform_from_source({"winlog": {"channel": "Security"}}) == "windows"
    assert _detect_platform_from_source({"agent": {"type": "auditbeat"}}) == "linux"
    assert _detect_platform_from_source({"event": {"module": "auditd"}}) == "linux"


def test_flat_dotted_source_classifies():
    # Raw-EVTX corpora (evtx-attack-samples) store fields as flat dotted keys, not nested objects.
    assert _detect_platform_from_source({"host.os.type": "windows"}) == "windows"
    assert _detect_platform_from_source({"winlog.channel": "Microsoft-Windows-Sysmon/Operational"}) == "windows"
    assert _detect_platform_from_source({"event.module": "sysmon"}) == "windows"


def test_unclassifiable_returns_none():
    assert _detect_platform_from_source({}) is None
    assert _detect_platform_from_source({"event": {"code": "1234"}}) is None
