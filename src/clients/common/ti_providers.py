"""Threat-intelligence providers: their names, their API keys, and asking the user for a missing one.

The names people and models use ("shodan", "VT", "AbuseIPDB") resolve to CrowdSentinel's provider
ids. A provider that needs a key it does not have is reported as a request for the assistant to ask
the user, never skipped in silence. A key the user gives is checked against the provider with one
real lookup, stored in a private file (mode 600, directory 700) that the server and CLI load at
start, and used at once.
"""

from __future__ import annotations

import logging
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from src.clients.common import threat_intel as ti


@dataclass(frozen=True)
class Provider:
    name: str
    env_var: str | None  # None: no key needed
    get_key_at: str
    free_tier: str
    aliases: tuple[str, ...]


PROVIDERS: dict[str, Provider] = {
    "shodan_internetdb": Provider(
        "Shodan InternetDB", None, "https://internetdb.shodan.io/", "free, no key",
        ("shodan", "shodan internetdb", "internetdb", "shodan-internetdb"),
    ),
    "virustotal": Provider(
        "VirusTotal", "VIRUSTOTAL_API_KEY", "https://www.virustotal.com/gui/join-us", "500 lookups a day, 4 a minute",
        ("vt", "virus total", "virus_total", "virustotal"),
    ),
    "abuseipdb": Provider(
        "AbuseIPDB", "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api", "1,000 IP lookups a day",
        ("abuse ipdb", "abuse-ipdb", "abuse_ipdb", "abuseipdb"),
    ),
    "threatfox": Provider(
        "ThreatFox", "THREATFOX_API_KEY", "https://auth.abuse.ch/", "free Auth-Key, no daily limit",
        ("threat fox", "threat_fox", "abuse.ch", "abusech"),
    ),
}  # fmt: skip

_KEY_RE = re.compile(r"[A-Za-z0-9_\-.]{16,256}")
_PROBE_IP = "8.8.8.8"  # a well-known public address: one cheap lookup that shows whether a key works


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


_LOOKUP = {_norm(alias): pid for pid, p in PROVIDERS.items() for alias in (pid, p.name, *p.aliases)}


def resolve_provider(name: str) -> str | None:
    """CrowdSentinel's provider id for a name people use ("shodan", "VT", "AbuseIPDB"), or None."""
    return _LOOKUP.get(_norm(name)) if isinstance(name, str) else None


def resolve_providers(names: list[str]) -> tuple[list[str], list[str]]:
    """(provider ids, the names that match no provider), in the order given, without repeats."""
    known: list[str] = []
    unknown: list[str] = []
    for name in names:
        pid = resolve_provider(name)
        if pid is None:
            unknown.append(name)
        elif pid not in known:
            known.append(pid)
    return known, unknown


def valid_names() -> dict[str, list[str]]:
    """Every provider id with the names it also answers to."""
    return {pid: [p.name, *p.aliases] for pid, p in PROVIDERS.items()}


def missing_key_requests(provider_ids: list[str]) -> list[dict]:
    """For each provider here that needs a key it does not have: what to ask the user, and how to
    pass the key on (set_threat_intel_key)."""
    requests = []
    for pid in provider_ids:
        p = PROVIDERS.get(pid)
        if p is None or p.env_var is None or os.environ.get(p.env_var):
            continue
        requests.append(
            {
                "provider": pid,
                "name": p.name,
                "env_var": p.env_var,
                "get_key_at": p.get_key_at,
                "free_tier": p.free_tier,
                "ask_user": (
                    f"{p.name} was not queried: no API key is set. Ask the user for their {p.name} API key "
                    f"(free account at {p.get_key_at}; {p.free_tier}). When they give it, call "
                    f"set_threat_intel_key(provider='{pid}', api_key=<the key>) and run the lookup again."
                ),
            }
        )
    return requests


def keys_file() -> Path:
    """Where keys given to CrowdSentinel are kept (CROWDSENTINEL_TI_KEYS_FILE overrides it)."""
    override = os.environ.get("CROWDSENTINEL_TI_KEYS_FILE")
    return Path(override) if override else Path.home() / ".crowdsentinel" / "secrets" / "threat_intel.env"


def _read_keys(path: Path) -> dict[str, str]:
    keys: dict[str, str] = {}
    try:
        if not path.is_file():
            return keys
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:  # unreadable or not text: no keys, never a failed start
        logging.getLogger(__name__).warning(f"threat-intel keys file {path} could not be read ({type(exc).__name__})")
        return keys
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip() in {p.env_var for p in PROVIDERS.values()} and _KEY_RE.fullmatch(value.strip()):
            keys[name.strip()] = value.strip()
    return keys


def load_saved_keys() -> list[str]:
    """Put the stored keys into the environment, never over a key the environment already has.
    Returns the providers whose key was loaded."""
    loaded = []
    saved = _read_keys(keys_file())
    for pid, p in PROVIDERS.items():
        if p.env_var and p.env_var in saved and not os.environ.get(p.env_var):
            os.environ[p.env_var] = saved[p.env_var]
            loaded.append(pid)
    return loaded


def _write_keys(path: Path, keys: dict[str, str]) -> None:
    """Replace the keys file atomically, private to this user (directory 700, file 600)."""
    created = not path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if created or path.parent == Path.home() / ".crowdsentinel" / "secrets":
        os.chmod(path.parent, 0o700)  # only a folder we made, or our own secrets folder
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".threat_intel.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(
                "# Threat-intel API keys given to CrowdSentinel (crowdsentinel ti set-key / set_threat_intel_key)\n"
            )
            handle.writelines(f"{name}={value}\n" for name, value in sorted(keys.items()))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _probe(pid: str, key: str) -> ti.EnrichmentResult | None:
    """One real lookup of a well-known public address with this key."""
    if pid == "virustotal":
        return ti.enrich_virustotal("ip", _PROBE_IP, api_key=key)
    if pid == "abuseipdb":
        return ti.enrich_abuseipdb(_PROBE_IP, api_key=key)
    if pid == "threatfox":
        return ti.enrich_threatfox("ip", _PROBE_IP, api_key=key)
    return None


def _check_key(pid: str, key: str) -> tuple[bool | None, str]:
    """(True: the provider accepted the key | False: it rejected it | None: could not tell, detail)."""
    name = PROVIDERS[pid].name
    try:
        result = _probe(pid, key)
    except Exception as exc:  # a network failure is not a verdict on the key
        return None, f"could not reach {name} to check the key ({type(exc).__name__})"
    if result is None or not result.error:
        return True, f"{name} accepted the key"
    error = result.error
    if re.search(r"\b(401|403)\b|unauthori[sz]ed|forbidden|invalid api key|wrong api key", error, re.IGNORECASE):
        return False, f"{name} rejected the key ({error[:120]})"
    return None, f"could not check the key with {name} ({error[:120]})"


def save_key(provider: str, api_key: str) -> dict:
    """Check `api_key` with one real lookup, then store it and use it at once. A key the provider
    rejects is not stored. The result never contains the key."""
    pid = resolve_provider(provider)
    if pid is None:
        return {"stored": False, "error": f"unknown provider '{provider}'", "valid_providers": valid_names()}
    p = PROVIDERS[pid]
    if p.env_var is None:
        return {"stored": False, "provider": pid, "error": f"{p.name} needs no key"}
    key = api_key.strip() if isinstance(api_key, str) else ""
    if not _KEY_RE.fullmatch(key):
        return {"stored": False, "provider": pid, "error": "an API key is 16-256 letters, digits, '_', '-' or '.'"}
    verified, detail = _check_key(pid, key)
    if verified is False:
        return {"stored": False, "provider": pid, "error": detail}
    path = keys_file()
    keys = _read_keys(path)
    keys[p.env_var] = key
    _write_keys(path, keys)
    os.environ[p.env_var] = key
    return {
        "stored": True,
        "provider": pid,
        "name": p.name,
        "verified": verified,
        "check": detail,
        "key_ends_with": key[-4:],
        "stored_in": str(path),
    }


def status() -> dict[str, dict]:
    """Each provider: whether it needs a key, whether one is set, and where to get one."""
    return {
        pid: {
            "name": p.name,
            "requires_key": p.env_var is not None,
            "key_set": p.env_var is None or bool(os.environ.get(p.env_var)),
            "env_var": p.env_var,
            "get_key_at": p.get_key_at,
            "free_tier": p.free_tier,
        }
        for pid, p in PROVIDERS.items()
    }
