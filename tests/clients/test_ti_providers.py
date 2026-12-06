"""Threat-intel providers (src/clients/common/ti_providers.py).

2026-12-05: a model asked for Shodan by the name "shodan"; CS knows it as "shodan_internetdb", so the
lookup was silently filtered to no provider and every IP came back "unknown". And a missing
VirusTotal/AbuseIPDB/ThreatFox key was skipped without a word, so the model never asked the user
for one. The names people use must resolve; a missing key must come back as a request to ask the
user; a key the user gives is checked, stored privately and used at once.
"""

from __future__ import annotations

import os
import stat

import pytest

from src.clients.common import ti_providers as tp
from src.clients.common.threat_intel import EnrichmentResult

KEY = "x" * 64  # an obviously fake key with the length of a VirusTotal one


@pytest.fixture
def keys_home(tmp_path, monkeypatch):
    monkeypatch.setenv("CROWDSENTINEL_TI_KEYS_FILE", str(tmp_path / "secrets" / "threat_intel.env"))
    for provider in tp.PROVIDERS.values():
        if provider.env_var:
            monkeypatch.delenv(provider.env_var, raising=False)
    return tmp_path


@pytest.mark.parametrize(
    ("name", "canonical"),
    [
        ("shodan", "shodan_internetdb"),
        ("Shodan InternetDB", "shodan_internetdb"),
        ("internetdb", "shodan_internetdb"),
        ("shodan_internetdb", "shodan_internetdb"),
        ("vt", "virustotal"),
        ("VirusTotal", "virustotal"),
        ("virus_total", "virustotal"),
        ("AbuseIPDB", "abuseipdb"),
        ("abuse-ipdb", "abuseipdb"),
        ("ThreatFox", "threatfox"),
        ("abuse.ch", "threatfox"),
    ],
)
def test_resolve_provider_accepts_the_names_in_use(name, canonical):
    assert tp.resolve_provider(name) == canonical


def test_resolve_providers_returns_the_unknown_names_too():
    assert tp.resolve_providers(["shodan", "VT", "greynoise"]) == (["shodan_internetdb", "virustotal"], ["greynoise"])


def test_valid_names_lists_every_provider_and_its_aliases():
    names = tp.valid_names()
    assert {"shodan_internetdb", "virustotal", "abuseipdb", "threatfox"} <= set(names)
    assert "shodan" in names["shodan_internetdb"] and "vt" in names["virustotal"]


def test_missing_key_requests_tell_the_assistant_to_ask_the_user(keys_home):
    requests = tp.missing_key_requests(["virustotal", "shodan_internetdb", "abuseipdb"])
    assert [r["provider"] for r in requests] == ["virustotal", "abuseipdb"]  # Shodan InternetDB needs none
    vt = requests[0]
    assert vt["env_var"] == "VIRUSTOTAL_API_KEY" and vt["get_key_at"].startswith("https://")
    assert "ask the user" in vt["ask_user"].lower() and "set_threat_intel_key" in vt["ask_user"]


def test_save_key_checks_it_stores_it_privately_and_uses_it_at_once(keys_home, monkeypatch):
    checked = []
    monkeypatch.setattr(tp, "_check_key", lambda provider, key: checked.append((provider, key)) or (True, "accepted"))
    out = tp.save_key("VT", KEY)
    assert out["provider"] == "virustotal" and out["stored"] and out["verified"]
    assert checked == [("virustotal", KEY)]
    assert os.environ["VIRUSTOTAL_API_KEY"] == KEY
    path = tp.keys_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert KEY not in str(out), "the key must never be echoed back"
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    assert tp.load_saved_keys() == ["virustotal"] and os.environ["VIRUSTOTAL_API_KEY"] == KEY


def test_a_key_the_provider_rejects_is_not_stored(keys_home, monkeypatch):
    monkeypatch.setattr(tp, "_check_key", lambda provider, key: (False, "VirusTotal rejected the key (HTTP 401)"))
    out = tp.save_key("virustotal", KEY)
    assert not out["stored"] and "401" in out["error"]
    assert "VIRUSTOTAL_API_KEY" not in os.environ and not tp.keys_file().exists()


def test_a_key_that_cannot_be_checked_is_stored_and_says_so(keys_home, monkeypatch):
    monkeypatch.setattr(tp, "_check_key", lambda provider, key: (None, "could not reach VirusTotal"))
    out = tp.save_key("virustotal", KEY)
    assert out["stored"] and out["verified"] is None and "could not reach" in out["check"]


@pytest.mark.parametrize(
    ("provider", "key", "error"),
    [
        ("greynoise", KEY, "unknown provider"),
        ("shodan", KEY, "needs no key"),
        ("virustotal", "abc def" * 4, "letters, digits"),
        ("virustotal", "short", "letters, digits"),
        ("virustotal", "x" * 64 + "\nEVIL=1", "letters, digits"),
    ],
)
def test_save_key_refuses_bad_input(keys_home, provider, key, error):
    out = tp.save_key(provider, key)
    assert not out["stored"] and error in out["error"]
    assert not tp.keys_file().exists()


def test_load_saved_keys_never_overrides_the_environment(keys_home, monkeypatch):
    monkeypatch.setattr(tp, "_check_key", lambda provider, key: (True, "accepted"))
    tp.save_key("abuseipdb", KEY)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "from-the-environment")
    assert tp.load_saved_keys() == []
    assert os.environ["ABUSEIPDB_API_KEY"] == "from-the-environment"  # pragma: allowlist secret


def test_check_key_reads_a_rejection_from_the_provider(monkeypatch):
    rejected = EnrichmentResult(provider="virustotal", ioc_type="ip", ioc_value="8.8.8.8", error="HTTP 401")
    monkeypatch.setattr(tp, "_probe", lambda provider, key: rejected)
    ok, detail = tp._check_key("virustotal", KEY)
    assert ok is False and "rejected" in detail
    monkeypatch.setattr(tp, "_probe", lambda provider, key: EnrichmentResult("virustotal", "ip", "8.8.8.8"))
    assert tp._check_key("virustotal", KEY)[0] is True


def test_an_unreadable_keys_file_never_stops_start_up(keys_home):
    """Review: a keys file that is not text made every crowdsentinel command and the server fail."""
    path = tp.keys_file()
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe\x00 not text")
    assert tp.load_saved_keys() == []


def test_a_custom_keys_path_leaves_its_folder_permissions_alone(tmp_path, monkeypatch):
    folder = tmp_path / "project"
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    monkeypatch.setenv("CROWDSENTINEL_TI_KEYS_FILE", str(folder / "ti.env"))
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(tp, "_check_key", lambda pid, key: (True, "accepted"))
    assert tp.save_key("virustotal", KEY)["stored"]
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755
    assert stat.S_IMODE((folder / "ti.env").stat().st_mode) == 0o600


def test_a_keys_folder_that_cannot_be_entered_never_stops_start_up(tmp_path, monkeypatch):
    locked = tmp_path / "locked"
    locked.mkdir()
    monkeypatch.setenv("CROWDSENTINEL_TI_KEYS_FILE", str(locked / "ti.env"))
    locked.chmod(0)
    try:
        assert tp.load_saved_keys() == []
    finally:
        locked.chmod(0o700)
