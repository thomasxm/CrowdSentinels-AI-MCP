"""Nuclei against the services nmap found, and its JSONL read as untrusted data.

Safety, fixed here rather than in configuration a client could reach:
- templates: posture's pinned, hash-verified release only, extracted fresh for the run (`-t`);
  update checks off (`-duc`);
- no out-of-band callbacks (`-ni`: interactsh servers are outside the organisation); redirects are
  never followed (`-dr`), so a scanned service cannot steer requests to another address;
- template types that run code, log in, chain other templates or reach beyond the target never
  load (EXCLUDED_TYPES); tags in EXCLUDED_TAGS never run (denial of service, fuzzing, intrusive
  checks, credential guessing). The `safe` profile (the default) also skips templates that prove a
  bug by sending its payload (PAYLOAD_TAGS); `standard` allows them. `network.nuclei_exclude_tags`
  only adds to these;
- raw requests/responses and template bodies are left out of the output (`-or -ot`), stdout is
  discarded, stderr kept bounded; rate limit and concurrency from posture.yaml; HOME is private.

Coverage is always partial: Nuclei gives no per-host completion signal (hosts are skipped after
errors, requests time out), so a result missing from a later run is not evidence of a fix.
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from pathlib import Path
from typing import Any

LAYER = "network"
EXCLUDED_TYPES = ("code", "headless", "file", "whois", "dns", "javascript", "workflow")
EXCLUDED_TAGS = ("dos", "fuzz", "fuzzing", "intrusive", "bruteforce", "brute-force", "default-login", "osint",
                 "creds-stuffing", "token-spray", "login-check")  # the last three call outside services  # fmt: skip
_URL = re.compile(r"https://[!-~]{1,2000}")  # a reference link: printable, no spaces
IGNORE_FILE = ".nuclei-ignore"  # the templates release's own exclusions (weak matchers, local-only checks)
MAX_IGNORE_BYTES = 256 << 10
PAYLOAD_TAGS = ("rce", "lfi", "rfi", "sqli", "xss", "ssrf", "xxe", "ssti", "injection", "traversal",
                "fileupload", "file-upload", "deserialization", "auth-bypass", "oast")  # fmt: skip
SEVERITIES = ("info", "low", "medium", "high", "critical")
HTTP_SERVICES = {"http", "https", "http-proxy", "http-alt", "ssl/http", "https-alt", "sun-answerbook", "upnp"}
TLS_PORTS = {443, 8443, 9443}
MAX_OUTPUT_BYTES = 16 << 20
MAX_LINE_BYTES = 64 << 10
MAX_STDERR_BYTES = 4096
_TEMPLATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")  # CVE templates are upper case: CVE-2021-41773
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_TAG = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


class NucleiError(ValueError):
    """Nuclei could not run, or its output cannot be used."""


def targets(address: str, ports: list[dict[str, Any]]) -> list[str]:
    """What Nuclei is pointed at: URLs for web services, host:port for the rest."""
    host = f"[{address}]" if ipaddress.ip_address(address).version == 6 else address
    found = []
    for port in ports:
        if port["proto"] != "tcp":
            continue
        if port["service"] in HTTP_SERVICES or port["port"] in {80, 443, 8080, 8443}:
            scheme = (
                "https"
                if "https" in port["service"] or "ssl" in port["service"] or port["port"] in TLS_PORTS
                else "http"
            )
            found.append(f"{scheme}://{host}:{port['port']}")
        else:
            found.append(f"{host}:{port['port']}")
    return found


def pack_ignores(templates: Path) -> tuple[list[str], list[Path]]:
    """(tags, template files) the release's `.nuclei-ignore` excludes; nuclei only applies it from
    its own config directory, which posture's runs never have. Malformed entries are dropped."""
    import yaml

    path = templates / IGNORE_FILE
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_IGNORE_BYTES:
        return [], []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (ValueError, yaml.YAMLError):
        return [], []
    data = data if isinstance(data, dict) else {}
    tags = [t for t in data.get("tags") or [] if isinstance(t, str) and _TAG.fullmatch(t)]
    files = []
    for name in data.get("files") or []:
        candidate = templates / name if isinstance(name, str) and ".." not in Path(name).parts else None
        if candidate is not None and not Path(name).is_absolute() and candidate.is_file():
            files.append(candidate)
    return tags, files


def excluded_tags(settings: Any, extra: list[str] | tuple[str, ...] = ()) -> list[str]:
    payload = PAYLOAD_TAGS if settings.nuclei_profile == "safe" else ()
    configured = (t for t in settings.nuclei_exclude_tags if _TAG.fullmatch(t))
    return sorted({*EXCLUDED_TAGS, *payload, *configured, *extra})


def argv(
    binary: str, templates: Path, target_file: Path, output: Path, settings: Any, exclude_list: Path | None = None
) -> list[str]:
    tags, _ = pack_ignores(templates)
    command = [
        binary, "-l", str(target_file), "-t", str(templates), "-jsonl", "-o", str(output), "-or", "-ot",
        "-silent", "-nc", "-duc", "-ni", "-dr", "-no-stdin", "-ept", ",".join(EXCLUDED_TYPES),
        "-etags", ",".join(excluded_tags(settings, tags)), "-severity", ",".join(settings.nuclei_severities),
        "-rl", str(settings.nuclei_rate_limit), "-c", "10", "-timeout", "10", "-retries", "1",
    ]  # fmt: skip
    return [*command, "-et", str(exclude_list)] if exclude_list is not None else command


def run(command: list[str], workdir: Path, timeout: int) -> None:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "LANG": "C.UTF-8"}
    errors = workdir / "stderr.txt"
    try:
        with errors.open("wb") as stderr:
            # no stdin: Nuclei reads targets from a piped one (the MCP server's own JSON-RPC stream)
            done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr,
                                  timeout=timeout, cwd=workdir, env=env, check=False)  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise NucleiError("nuclei did not finish in time") from exc
    if done.returncode != 0:
        size = errors.stat().st_size
        with errors.open("rb") as handle:
            handle.seek(max(0, size - MAX_STDERR_BYTES))
            tail = " ".join(handle.read().decode(errors="replace").split()[-30:])
        raise NucleiError(f"nuclei exited {done.returncode}: {tail[-300:]}")  # the end says why


def _result(item: Any) -> dict[str, Any] | None:
    """One JSONL record as a result, or None when any field is missing or of the wrong shape."""
    if not isinstance(item, dict) or not isinstance(item.get("info"), dict):
        return None
    info = item["info"]
    template, severity = item.get("template-id"), info.get("severity")
    if not isinstance(template, str) or not _TEMPLATE.fullmatch(template):
        return None
    if not isinstance(severity, str) or severity.lower() not in SEVERITIES:
        return None
    raw_ip = item.get("ip")
    try:
        address = str(ipaddress.ip_address(raw_ip if isinstance(raw_ip, str) else ""))
    except ValueError:
        return None
    classification = info.get("classification")
    listed = classification.get("cve-id") if isinstance(classification, dict) else None
    cves = (
        [c.upper() for c in listed if isinstance(c, str) and _CVE.fullmatch(c.upper())]
        if isinstance(listed, list)
        else []
    )
    name, matched = info.get("name"), item.get("matched-at")
    remediation, references = info.get("remediation"), info.get("reference")
    reference = next((r for r in references if isinstance(r, str) and _URL.fullmatch(r)), None) if isinstance(
        references, list) else None  # fmt: skip
    return {
        "advice": " ".join(remediation.split())[:600] if isinstance(remediation, str) and remediation.strip() else None,
        "reference": reference,
        "address": address, "template": template, "severity": severity.lower(), "cves": sorted(set(cves))[:5],
        "name": " ".join((name if isinstance(name, str) else template).split())[:200],
        "matched": " ".join((matched if isinstance(matched, str) else "").split())[:300],
    }  # fmt: skip


def parse(output: Path) -> tuple[list[dict[str, Any]], bool]:
    """(usable results, whether the output was cut at MAX_OUTPUT_BYTES). Malformed or oversized
    lines are skipped one by one; they never cost the other results."""
    if not output.exists():
        return [], False
    results, read, truncated = [], 0, False
    with output.open("rb") as handle:
        while raw := handle.readline(MAX_LINE_BYTES + 1):
            read += len(raw)
            if read > MAX_OUTPUT_BYTES:
                truncated = True
                break
            if len(raw) > MAX_LINE_BYTES:  # an oversized line: skip the rest of it, a bounded read at a time
                while raw and not raw.endswith(b"\n") and read <= MAX_OUTPUT_BYTES:
                    raw = handle.readline(MAX_LINE_BYTES + 1)
                    read += len(raw)
                continue
            try:
                result = _result(json.loads(raw))
            except ValueError:
                continue
            if result is not None:
                results.append(result)
    return results, truncated


def findings(host_id: str, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A CVE template is a vulnerability finding (so KEV/EPSS/SSVC apply); others are rule findings."""
    found, seen = [], set()
    for result in results:
        title = f"{result['name']} at {result['matched']}"[:300]
        if result["cves"]:
            for cve in result["cves"]:
                if (cve, result["template"]) not in seen:
                    seen.add((cve, result["template"]))
                    found.append({"host_id": host_id, "layer": LAYER, "confidence": "medium", "title": title,
                                  "vulnerability": {"id": cve, "severity": result["severity"],
                                                    **({"reference": result["reference"]} if result.get("reference") else {})},
                                  **({"advice": result["advice"]} if result.get("advice") else {}),
                                  "control_refs": [f"nuclei:{result['template']}"]})  # fmt: skip
        elif result["template"] not in seen:
            seen.add(result["template"])
            found.append({"host_id": host_id, "layer": LAYER, "confidence": "medium", "title": title,
                          "rule": {"id": f"nuclei.{result['template']}", "name": result["name"], "ruleset": "nuclei",
                                   "severity": result["severity"],
                                   **({"reference": result["reference"]} if result.get("reference") else {})},
                          **({"advice": result["advice"]} if result.get("advice") else {})})  # fmt: skip
    return found
