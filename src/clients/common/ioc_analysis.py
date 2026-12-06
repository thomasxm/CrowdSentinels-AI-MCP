"""IoC Analysis and Decision-Making Client for incident response."""

import collections
import math
import re
from datetime import datetime, timezone
from typing import Any

from src.clients.base import SearchClientBase
from src.clients.common import decoders
from src.clients.common.attack_mapping import CONTENT_PATTERNS as _CONTENT_PATTERNS
from src.clients.common.attack_mapping import EVENT_CODE_MAP as _EVENT_CODE_MAP
from src.clients.common.deobfuscate import LongTailBudget, apply_recipe, deobfuscate
from src.clients.common.report_frameworks import diamond_model, pyramid_of_pain

# Recover IoCs from DECODED command text (a C2 hidden inside -EncodedCommand is invisible
# to plaintext extraction until deobfuscate() peels it — see deobfuscate.py).
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _real_ipv4s(text: str) -> list[str]:
    """Dotted quads that are addresses (each octet 0-255): "9.311.0.302" (a reversed IP) is not."""
    return [ip for ip in _IPV4_RE.findall(text) if all(int(octet) <= 255 for octet in ip.split("."))]


_URL_RE = re.compile(r"https?://[^\s'\"<>|)]+", re.IGNORECASE)
# Cheap "looks encoded" gate for _decoded_iocs — avoids running the decoder on every command.
# Admits base64 markers, a long hex run, percent-encoding runs, char-code lists, Ascii85, the
# tell-tale fragments of a reversed or ROT13 URL/keyword, and random-looking tokens: 4.6+ bits a
# character, or 0.88+ of the most a token of that length can have (encoded tokens measure 0.90-1.00;
# paths, URLs, GUIDs, package names and CamelCase 0.70-0.84), so every encoding the decoder's long
# tail handles reaches it, while ordinary command lines do not pay for a decode.
_B64_HINTS = ("-enc", "frombase64", "base64")
_OBFUSCATION_HINTS = ("<~", "//:ptth", "//:sptth", "llehsrewop", "gnirtsdaolnwod", "uggc://", "uggcf://", "cbjrefuryy")
# "http://" and "https://" in Base64 (standard or URL-safe) at each of the 3 byte alignments: a short
# encoded URL is too short for the entropy rules
_B64_URL_HINTS = ("aHR0cDovL", "aHR0cHM6Ly", "h0dHA6Ly", "h0dHBzOi8v", "odHRwOi8v", "odHRwczovL")
_HEX_HINT_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}|[0-9a-fA-F]{16,}")
_PERCENT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
# one way to match each separator: "\s*[,; ]\s*" let a space run split three ways (exponential backtracking)
_CHARCODES_RE = re.compile(r"\b\d{2,3}(?:(?:\s*[,;]\s*|\s+)\d{2,3}){7,}\b")
# labelled hashes ("SHA256=...", "md5:...") and GUIDs look random but are not encodings (Sysmon/EDR
# events carry several); a bare hex run is kept: a 16/20/32-byte hex payload has a hash's length
_HASH_OR_GUID_RE = re.compile(
    r"(?i)\b(?:md5|sha1|sha256|sha384|sha512|imphash|hash(?:es)?)\s*[=:]\s*[0-9a-f]{32,128}\b"
    r"|\{?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}?"
)
# Base32 (A-Z, 2-7) has 32 symbols, so its runs never reach the entropy share of a 64-symbol alphabet
_BASE32_RE = re.compile(r"(?<![A-Za-z0-9])(?=[A-Z]*[2-7])[A-Z2-7]{16,}={0,6}(?![A-Za-z0-9])")
_LONG_TOKEN_RE = re.compile(r"\S{16,}")
_ENCODED_ENTROPY = 4.6
_ENCODED_ENTROPY_SHARE = 0.88


BULK_LONG_TAIL_BUDGET = 2_048  # characters of long tail per field in bulk analysis (decode_command: 8 KiB)
BULK_LONG_TAIL_SECONDS = 10.0  # long-tail seconds spent across all the events of one bulk call


def _entropy(token: str) -> float:
    counts = collections.Counter(token)
    return -sum(n / len(token) * math.log2(n / len(token)) for n in counts.values())


_SEPARATORS_RE = re.compile(r"[/\\.:,\[\]]")  # what structures paths and options ("-", "_", "=" are encodings')
_NAME_SEPARATORS_RE = re.compile(r"[/\\.:,\[\]=_-]")
_ALNUM_RUN_RE = re.compile(r"[0-9A-Za-z]{20,64}")


def _random_looking(token: str) -> bool:
    """4.6+ bits a character, or 0.88+ of the most a run of that length can have, measured on the longest
    separator-free run (20+; "TerminalSessionId" is 17, a short URL encodes to 20-23): "medjed-workspace" or "[kworker/R-ipv6_addrconf]" is words, not an encoding."""
    if _entropy(token) >= _ENCODED_ENTROPY:
        return True
    # the longest run between path separators, and between those and "=", "_", "-" too: base64url keeps
    # "-" "_" in one run, while a base85 token often scores only once "=" splits it
    runs = (max(_SEPARATORS_RE.split(token), key=len), max(_NAME_SEPARATORS_RE.split(token), key=len))
    return any(
        len(run) >= 20 and _entropy(run) / math.log2(min(len(run), 64)) >= _ENCODED_ENTROPY_SHARE for run in runs
    )


def _short_encoded_url(tokens: list[str]) -> bool:
    """A 20-64 character alphanumeric run that base58 or base62 decodes to a URL: too short for the
    entropy rules to tell from a name, so the two decoders are asked (microseconds each) about every run.
    Only for text the bulk long tail can decode (BULK_LONG_TAIL_BUDGET, 2 KiB: at most ~100 runs), so
    there is no probe cap for decoy runs to use up, and longer text costs nothing here."""
    runs = (match.group() for token in tokens for match in _ALNUM_RUN_RE.finditer(token))
    for run in runs:
        for operation in ("from_base58", "from_base62"):
            try:
                if b"://" in decoders.decode(operation, run):
                    return True
            except Exception:  # noqa: S112 - not that encoding
                continue
    return False


def _looks_encoded(text: str) -> bool:
    """True if `text` plausibly hides an encoded payload worth handing to the decoder."""
    low = text.lower()
    if "==" in text or any(h in low for h in _B64_HINTS + _OBFUSCATION_HINTS):
        return True
    if any(h in text for h in _B64_URL_HINTS):
        return True
    text = _HASH_OR_GUID_RE.sub(" ", text)
    if (
        _HEX_HINT_RE.search(text)
        or _PERCENT_RUN_RE.search(text)
        or _CHARCODES_RE.search(text)
        or _BASE32_RE.search(text)
    ):
        return True
    tokens = _LONG_TOKEN_RE.findall(text)[:32]
    return any(_random_looking(token) for token in tokens) or (
        len(text) <= BULK_LONG_TAIL_BUDGET and _short_encoded_url(tokens)
    )


def _as_text(value) -> str | None:
    """A field value as text: shippers store some fields as lists (["sh", "-c", ...]) or numbers, and
    every caller treats the value as a string (set member, .lower(), join): a list joins with spaces."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        parts = [str(item) for item in value if item is not None and not isinstance(item, (dict, list, tuple))]
        return " ".join(parts) or None
    if isinstance(value, dict):
        return None
    return str(value)


# Fields that may carry an encoded command. `message` matters because threat_hunt_search's
# condensed sample_events put the whole log line (incl. the -EncodedCommand) THERE, not in a
# structured command-line field — so omitting it left iocs_found empty on the hunt-output path.
_CMD_FIELDS = (
    "winlog.event_data.CommandLine",
    "process.command_line",
    "powershell.file.script_block_text",
    "process.title",
    "message",
)


def _unreadable_search_results(search_results: Any) -> str | None:
    """Why `search_results` cannot be analysed, or None when it is a search answer in a known
    shape (hits as a list or an ES hits object, hunt sample_events, or the events list that
    eql_search, hunt_for_ioc and search_with_lucene answer with)."""
    if isinstance(search_results, dict):
        if "sample_events" in search_results or isinstance(search_results.get("hits"), (list, dict)):
            return None
        if isinstance(search_results.get("events"), list):
            return None
        if search_results.get("error"):
            return f"the search failed ({str(search_results['error'])[:200]})"
        if isinstance(search_results.get("response"), str):
            return "the search answer was cut to fit the size limit, so its events cannot be read"
    return "this is not a search answer (expected hits or sample_events)"


class IoCAnalysisClient(SearchClientBase):
    """Client for analyzing IoCs and making incident response decisions."""

    # Pyramid of Pain - prioritize IoCs based on difficulty to change
    PYRAMID_OF_PAIN = {
        "hash": {"priority": 1, "difficulty": "Trivial", "description": "Easily changed by attackers"},
        "ip": {"priority": 2, "difficulty": "Easy", "description": "Can be changed quickly"},
        "domain": {"priority": 3, "difficulty": "Simple", "description": "Takes some effort to change"},
        "network_artifact": {"priority": 4, "difficulty": "Annoying", "description": "Requires infrastructure changes"},
        "tool": {"priority": 5, "difficulty": "Challenging", "description": "Requires tool development"},
        "ttps": {"priority": 6, "difficulty": "Tough", "description": "Fundamental behavior patterns"},
    }

    # MITRE ATT&CK mapping for common Windows events.
    # Re-pointed to the authoritative attack_mapping layer (Gap 4) — name and
    # {technique, tactic, name} dict shape preserved for analyze_search_results
    # output (tactic strings stay Title Case; 4624 deliberately corrected to
    # "Initial Access").
    MITRE_ATTACK_MAPPING = {
        code: {"technique": ref.technique, "tactic": ref.tactic, "name": ref.name}
        for code, ref in _EVENT_CODE_MAP.items()
    }

    # Content-based patterns for MITRE mapping when event codes alone are insufficient.
    # Checked against event message/command_line content (case-insensitive).
    # Re-pointed to attack_mapping.CONTENT_PATTERNS; keys preserved byte-identically.
    MITRE_CONTENT_PATTERNS = {
        pattern: {"technique": ref.technique, "tactic": ref.tactic, "name": ref.name}
        for pattern, ref in _CONTENT_PATTERNS.items()
    }

    def analyze_search_results(self, search_results: dict, context: str = "") -> dict:
        """
        Analyze search results and provide insights with follow-up recommendations.

        Args:
            search_results: Results from a search query (supports multiple formats)
            context: Context about what was searched for

        Returns:
            Analysis with insights, IoCs, and recommended follow-up queries

        Supported formats:
            1. Standard ES: {"hits": {"hits": [...], "total": {"value": N}}}
            2. Simplified:  {"hits": [...], "total": N}
            3. Smart search: {"hits": [...], "total_hits": N}
        """
        analysis: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "context": context,
            "summary": {},
            "iocs_found": [],
            "mitre_attack_techniques": [],
            "severity_assessment": "unknown",
            "recommended_followup": [],
            "raw_insights": [],
        }

        # Every MCP tool answer goes through limit_response_size, which wraps it as
        # {"response": <result>, "metadata": {...}}; an AI passes that straight on. Looking only at
        # the top level found no events and reported a seeded attack as "No suspicious activity".
        while (
            isinstance(search_results, dict)
            and isinstance(search_results.get("response"), dict)
            and not {"hits", "sample_events", "events"} & set(search_results)
        ):
            search_results = search_results["response"]

        # Only an answer in a known shape may be called clean: anything else (an answer the
        # size limit cut to a string, an error, an unknown dict) used to read as zero events.
        unreadable = _unreadable_search_results(search_results)
        if unreadable:
            analysis["summary"]["status"] = f"Not analysed: {unreadable}"
            analysis["recommended_followup"].append(
                "Re-run the search with a smaller size, a _source field filter or an aggregation, "
                "then analyse that answer"
            )
            return analysis  # severity stays "unknown"

        # Extract total hits and events - handle multiple input formats:
        #   1. Standard ES:     {"hits": {"hits": [...], "total": {"value": N}}}
        #   2. Simplified:      {"hits": [...], "total": N}
        #   3. Smart search:    {"hits": [...], "total_hits": N}
        #   4. Hunt CLI output: {"sample_events": [...], "summary": {"total_hits": N}}
        hits_data = search_results.get("hits", {})

        # Check for hunt CLI output format first (sample_events + summary)
        if "sample_events" in search_results:
            events = search_results["sample_events"]
            summary_data = search_results.get("summary", {})
            total_hits = summary_data.get("total_hits", len(events)) if isinstance(summary_data, dict) else len(events)
            # Carry forward any IoCs and MITRE mappings already computed by hunt
            if search_results.get("iocs"):
                analysis["piped_iocs"] = search_results["iocs"]
            if search_results.get("mitre_techniques"):
                analysis["piped_mitre"] = search_results["mitre_techniques"]
        elif "hits" not in search_results and isinstance(search_results.get("events"), list):
            # eql_search / hunt_for_ioc / search_with_lucene: {"total_hits": N, "events": [ES hits]}
            events = search_results["events"]
            total = search_results.get("total_hits")
            total_hits = total if isinstance(total, int) else len(events)
        elif isinstance(hits_data, list):
            # Simplified format: {"hits": [...], "total": N}
            events = hits_data
            total_hits = search_results.get("total", search_results.get("total_hits", len(events)))
        elif isinstance(hits_data, dict):
            # Standard ES format: {"hits": {"hits": [...], "total": {"value": N}}}
            events = hits_data.get("hits", [])
            total_data = hits_data.get("total", {})
            if isinstance(total_data, dict):
                total_hits = total_data.get("value", 0)
            else:
                total_hits = total_data if isinstance(total_data, int) else 0
        else:
            events = []
            total_hits = 0

        analysis["summary"]["total_events"] = total_hits

        if total_hits == 0 and len(events) == 0:
            analysis["summary"]["status"] = "No suspicious activity detected"
            analysis["severity_assessment"] = "low"
            return analysis
        analysis["summary"]["events_analyzed"] = len(events)

        # Extract IoCs from events
        iocs = self._extract_iocs_from_events(events)
        analysis["iocs_found"] = iocs

        # Map to MITRE ATT&CK
        techniques = self._map_to_mitre_attack(events)
        analysis["mitre_attack_techniques"] = techniques

        # Assess severity
        severity = self._assess_severity(total_hits, iocs, techniques)
        analysis["severity_assessment"] = severity

        # Generate insights
        insights = self._generate_insights(events, iocs, techniques)
        analysis["raw_insights"] = insights

        # Recommend follow-up queries
        followup = self._recommend_followup_queries(iocs, events, context)
        analysis["recommended_followup"] = followup

        return analysis

    def _extract_iocs_from_events(self, events: list[dict]) -> list[dict]:
        """Extract IoCs from event data.

        Handles both standard ES format (with _source wrapper) and simplified format
        (direct documents).
        """
        iocs = []
        seen = set()

        clock = LongTailBudget(BULK_LONG_TAIL_SECONDS)  # long-tail seconds the whole call may spend
        for event in events:
            # Handle both formats: {"_source": {...}} or direct document
            source = event.get("_source", event) if isinstance(event, dict) else {}

            # Extract IPs
            for ip_field in ["source.ip", "destination.ip", "client.ip"]:
                for ip in self._get_nested_values(source, ip_field):
                    if ip not in seen:
                        iocs.append(
                            {
                                "type": "ip",
                                "value": ip,
                                "pyramid_priority": self.PYRAMID_OF_PAIN["ip"]["priority"],
                                "field": ip_field,
                            }
                        )
                        seen.add(ip)

            # Extract usernames
            for user in self._get_nested_values(source, "user.name"):
                if user in seen or user == "SYSTEM":
                    continue
                iocs.append(
                    {
                        "type": "user",
                        "value": user,
                        "pyramid_priority": 4,  # Network artifact level
                        "field": "user.name",
                    }
                )
                seen.add(user)

            # Extract process names
            for process in self._get_nested_values(source, "winlog.event_data.NewProcessName"):
                if process in seen:
                    continue
                iocs.append(
                    {
                        "type": "process",
                        "value": process,
                        "pyramid_priority": self.PYRAMID_OF_PAIN["tool"]["priority"],
                        "field": "winlog.event_data.NewProcessName",
                    }
                )
                seen.add(process)

            # Extract command lines (TTPs)
            cmdline = self._get_nested_value(source, "winlog.event_data.CommandLine")
            if cmdline and cmdline not in seen:
                iocs.append(
                    {
                        "type": "commandline",
                        "value": cmdline,
                        "pyramid_priority": self.PYRAMID_OF_PAIN["ttps"]["priority"],
                        "field": "winlog.event_data.CommandLine",
                    }
                )
                seen.add(cmdline)

            # Extract hostnames
            for hostname in self._get_nested_values(source, "host.name"):
                if hostname not in seen:
                    iocs.append({"type": "hostname", "value": hostname, "pyramid_priority": 3, "field": "host.name"})
                    seen.add(hostname)

            # Decode encoded command lines and recover the IoCs the wrapper hid (e.g. a C2 IP
            # inside -EncodedCommand). Without this, iocs_found is empty for encoded payloads.
            iocs.extend(self._decoded_iocs(source, seen, clock))

        # Sort by pyramid priority (higher priority first)
        iocs.sort(key=lambda x: x["pyramid_priority"], reverse=True)

        return iocs

    def _decoded_iocs(self, source: dict, seen: set, clock: LongTailBudget | None = None) -> list[dict]:
        """Deobfuscate command-line fields and extract IPs/URLs that only exist encoded.

        Each recovered IoC records the decode `recipe` (e.g. ["base64→utf-16le"]) and a
        `decoded:<field>` provenance, so an analyst sees it came from a decoded payload.
        """
        out: list[dict] = []
        for field in _CMD_FIELDS:
            text = self._get_nested_value(source, field)
            if not text or not _looks_encoded(text):
                continue  # cheap gate: only pay for deobfuscation on plausibly-encoded text
            # bulk: a smaller long-tail budget, so a flood of long noisy fields stays cheap
            result = deobfuscate(text, long_tail_budget=BULK_LONG_TAIL_BUDGET, long_tail_clock=clock)
            if not result.decoded:
                continue
            decoded_text = "\n".join(layer.text for layer in result.layers)
            for value in _URL_RE.findall(decoded_text):
                if value not in seen:
                    seen.add(value)
                    out.append(
                        {
                            "type": "url",
                            "value": value,
                            "pyramid_priority": self.PYRAMID_OF_PAIN["domain"]["priority"],
                            "field": f"decoded:{field}",
                            "decoded_recipe": result.recipe,
                        }
                    )
            for value in _real_ipv4s(decoded_text):
                if value not in seen:
                    seen.add(value)
                    out.append(
                        {
                            "type": "ip",
                            "value": value,
                            "pyramid_priority": self.PYRAMID_OF_PAIN["ip"]["priority"],
                            "field": f"decoded:{field}",
                            "decoded_recipe": result.recipe,
                        }
                    )
        return out

    def decode_command(self, text: str, extract_iocs: bool = True, recipe: list | None = None) -> dict:
        """Decode one obfuscated command string and extract the IoCs/techniques it hides.

        Backs the `decode_command` MCP tool and `crowdsentinel decode`. Without `recipe`, decodes
        automatically (stdlib core, then CrowdSentinel's decoders for the long tail). With `recipe`
        (named decoding operations in order, e.g. a Vigenère key or a multi-byte XOR), applies it
        first and decodes its result further automatically. Returns the decode recipe + layers, and
        (when `extract_iocs`) the IPs/URLs and ATT&CK techniques recovered from the decoded text; a
        bad recipe or a step that cannot decode returns {"error": ...}.
        """
        original = text or ""
        layers = []
        if recipe:
            try:
                layers = apply_recipe(original, recipe)
            except ValueError as exc:
                return {"error": str(exc)}
        result = deobfuscate(layers[-1].text if layers else original)
        layers += list(result.layers)
        out: dict[str, Any] = {
            "decoded": bool(layers),
            "recipe": [layer.recipe for layer in layers],
            "layers": [{"recipe": layer.recipe, "text": layer.text} for layer in layers],
        }
        if layers:
            decoded_text = "\n".join(layer.text for layer in layers)  # what was hidden, not the input itself
            combined = "\n".join([original, decoded_text])
            if extract_iocs:
                iocs: list[dict] = []
                seen: set[str] = set()
                for value in _URL_RE.findall(decoded_text):
                    if value not in seen:
                        seen.add(value)
                        iocs.append({"type": "url", "value": value})
                for value in _real_ipv4s(decoded_text):
                    if value not in seen:
                        seen.add(value)
                        iocs.append({"type": "ip", "value": value})
                out["iocs"] = iocs
            # Technique mapping is independent of IoC extraction (the tool contract lists
            # `techniques` separately), so it must run even when extract_iocs is False —
            # reuse the content-pattern mapper over the decoded text (DownloadString→T1105, …).
            out["techniques"] = self._map_to_mitre_attack([{"_source": {"message": combined}}])
        return out

    def _map_to_mitre_attack(self, events: list[dict]) -> list[dict]:
        """Map events to MITRE ATT&CK techniques.

        Uses two detection methods:
        1. Event code mapping — known Windows event IDs to MITRE techniques
        2. Content pattern matching — scans message/command_line for known
           attack tool signatures (e.g., MiniDumpWriteDump, mimikatz, psexec)

        Handles both standard ES format (with _source wrapper) and simplified format.
        """
        techniques = []
        seen_techniques = set()

        def _add_technique(technique_id, mapping, event_code=None):
            if technique_id not in seen_techniques:
                techniques.append(
                    {
                        "technique_id": technique_id,
                        "technique_name": mapping["name"],
                        "tactic": mapping["tactic"],
                        "event_code": event_code or "content",
                        "count": 1,
                    }
                )
                seen_techniques.add(technique_id)
            else:
                for t in techniques:
                    if t["technique_id"] == technique_id:
                        t["count"] += 1

        clock = LongTailBudget(BULK_LONG_TAIL_SECONDS)  # long-tail seconds the whole call may spend
        for event in events:
            # Handle both formats: {"_source": {...}} or direct document
            source = event.get("_source", event) if isinstance(event, dict) else {}

            # Try multiple field names for event code
            event_code = (
                self._get_nested_value(source, "event.code")
                or source.get("code")
                or self._get_nested_value(source, "winlog.event_id")
            )

            # 1. Event code mapping
            if event_code and str(event_code) in self.MITRE_ATTACK_MAPPING:
                mapping = self.MITRE_ATTACK_MAPPING[str(event_code)]
                _add_technique(mapping["technique"], mapping, event_code)

            # 2. Content pattern matching — scan message and command_line.
            # auditbeat has NO process.command_line: the full command is process.title and
            # the binary is process.name, so include both or Linux events map to nothing.
            fields = [
                self._get_nested_value(source, "message") or "",
                self._get_nested_value(source, "process.command_line") or "",
                self._get_nested_value(source, "winlog.event_data.CommandLine") or "",
                self._get_nested_value(source, "process.executable") or "",
                self._get_nested_value(source, "process.title") or "",
                self._get_nested_value(source, "process.name") or "",
            ]
            content = " ".join(filter(None, fields))
            if content.strip():
                # Extend the scanned text with any decoded command layer so signatures inside an
                # -EncodedCommand (DownloadString→T1105, etc.) match instead of hiding in base64.
                # the stdlib core on every event (cheap, as before); the long tail only where it looks
                # encoded, within the call's shared time bound
                layers = list(deobfuscate(content, long_tail=False).layers)
                for value in dict.fromkeys(value for value in fields if isinstance(value, str) and value):
                    if _looks_encoded(value):  # each distinct field once: the command line repeats 2-3 times
                        tail = deobfuscate(value, long_tail_budget=BULK_LONG_TAIL_BUDGET, long_tail_clock=clock)
                        layers += tail.layers
                if layers:
                    content = content + "\n" + "\n".join(layer.text for layer in layers)
                for pattern, mapping in self.MITRE_CONTENT_PATTERNS.items():
                    if pattern.lower() in content.lower():
                        _add_technique(mapping["technique"], mapping)

        return techniques

    def _assess_severity(self, total_hits: int, iocs: list[dict], techniques: list[dict]) -> str:
        """Assess severity based on findings.

        Severity is driven primarily by *what* was detected (technique
        criticality) and secondarily by volume.  A single LSASS dump is
        critical regardless of event count.
        """
        severity_score = 0

        # Factor 1: Volume of events (minor weight)
        if total_hits > 100:
            severity_score += 2
        elif total_hits > 10:
            severity_score += 1

        # Factor 2: High-priority IoCs (TTPs — Pyramid of Pain level 5+)
        high_priority_iocs = [ioc for ioc in iocs if ioc.get("pyramid_priority", 0) >= 5]
        severity_score += min(len(high_priority_iocs), 3)

        # Factor 3: MITRE ATT&CK techniques — weighted by criticality
        critical_tactics = {"Credential Access", "Privilege Escalation", "Lateral Movement"}
        high_tactics = {"Execution", "Defense Evasion", "Command and Control"}
        critical_techniques = {"T1003", "T1003.001", "T1003.002", "T1003.003"}  # Credential dumping

        for technique in techniques:
            tid = technique.get("technique_id", "")
            tactic = technique.get("tactic", "")

            # Credential dumping techniques are always critical
            if tid in critical_techniques or any(tid.startswith(ct) for ct in critical_techniques):
                severity_score += 5
            elif tactic in critical_tactics:
                severity_score += 3
            elif tactic in high_tactics:
                severity_score += 2
            else:
                severity_score += 1

        # Determine severity level
        if severity_score >= 7:
            return "critical"
        if severity_score >= 4:
            return "high"
        if severity_score >= 2:
            return "medium"
        return "low"

    def _generate_insights(self, events: list[dict], iocs: list[dict], techniques: list[dict]) -> list[str]:
        """Generate human-readable insights from the analysis."""
        insights = []

        # Event volume insights
        if len(events) > 50:
            insights.append(f"HIGH VOLUME: Detected {len(events)} security events, indicating significant activity")

        # IoC insights
        user_iocs = [ioc for ioc in iocs if ioc["type"] == "user"]
        if len(user_iocs) > 3:
            insights.append(f"MULTIPLE USERS: {len(user_iocs)} different user accounts involved")

        hostname_iocs = [ioc for ioc in iocs if ioc["type"] == "hostname"]
        if len(hostname_iocs) > 1:
            insights.append(f"LATERAL SPREAD: Activity detected across {len(hostname_iocs)} different hosts")

        # Command line insights
        cmdline_iocs = [ioc for ioc in iocs if ioc["type"] == "commandline"]
        suspicious_keywords = ["encoded", "bypass", "hidden", "download", "invoke"]
        for cmdline in cmdline_iocs:
            for keyword in suspicious_keywords:
                if keyword.lower() in cmdline["value"].lower():
                    insights.append(f"SUSPICIOUS COMMAND: Detected '{keyword}' in command line execution")
                    break

        # MITRE ATT&CK insights
        if techniques:
            tactics = set(t["tactic"] for t in techniques)
            insights.append(
                f"MITRE ATT&CK: Detected techniques from {len(tactics)} different tactics: {', '.join(tactics)}"
            )

        # Specific technique insights
        for technique in techniques:
            if technique["count"] > 5:
                insights.append(
                    f"REPEATED TECHNIQUE: {technique['technique_name']} ({technique['technique_id']}) occurred {technique['count']} times"
                )

        return insights

    def _recommend_followup_queries(self, iocs: list[dict], events: list[dict], context: str) -> list[dict]:
        """Recommend follow-up queries based on findings."""
        recommendations = []

        # Prioritize by Pyramid of Pain (investigate high-priority IoCs first)
        high_priority_iocs = [ioc for ioc in iocs if ioc["pyramid_priority"] >= 4]

        for ioc in high_priority_iocs[:5]:  # Top 5 high-priority IoCs
            if ioc["type"] == "user":
                recommendations.append(
                    {
                        "priority": "high",
                        "reason": f"Investigate all activity for user '{ioc['value']}'",
                        "tool": "get_host_activity_timeline",
                        "parameters": {"search_scope": "all_indices", "ioc": ioc["value"], "ioc_type": "user"},
                        "query_description": f"Search for all events involving user {ioc['value']} to understand scope",
                    }
                )

            elif ioc["type"] == "hostname":
                recommendations.append(
                    {
                        "priority": "high",
                        "reason": f"Perform forensic timeline analysis on host '{ioc['value']}'",
                        "tool": "get_host_activity_timeline",
                        "parameters": {"hostname": ioc["value"], "timeframe": "extended"},
                        "query_description": f"Get complete activity timeline for {ioc['value']}",
                    }
                )

            elif ioc["type"] == "process":
                recommendations.append(
                    {
                        "priority": "medium",
                        "reason": f"Search for other instances of process '{ioc['value']}'",
                        "tool": "hunt_for_ioc",
                        "parameters": {"ioc": ioc["value"], "ioc_type": "process"},
                        "query_description": f"Find all executions of {ioc['value']} across the environment",
                    }
                )

        # Recommend correlation queries
        if len(high_priority_iocs) > 1:
            recommendations.append(
                {
                    "priority": "high",
                    "reason": "Correlate multiple IoCs to identify attack chain",
                    "tool": "custom_correlation",
                    "parameters": {"iocs": [ioc["value"] for ioc in high_priority_iocs[:3]]},
                    "query_description": "Build timeline showing relationship between identified IoCs",
                }
            )

        return recommendations

    def _get_nested_values(self, data: dict, path: str) -> list[str]:
        """Each value at a dotted path as text: a list field (several IPs, users or hosts) gives one
        item each, where _get_nested_value joins them (right for a command line's arguments)."""
        stack, items = [self._get_nested_value(data, path, as_text=False)], []
        while stack:  # lists inside lists too: every scalar is its own value
            item = stack.pop()
            if isinstance(item, (list, tuple)):
                stack.extend(reversed(item))
            elif (text := _as_text(item)) is not None and text:
                items.append(text)
        return items

    def _get_nested_value(self, data: dict, path: str, as_text: bool = True) -> str | None:
        """Get a value by dotted path, supporting BOTH layouts.

        Some shippers store ECS fields nested (``{"event": {"code": "1"}}``);
        others (e.g. the evtx ingest) store them as flat dotted keys
        (``{"event.code": "1"}``). Try the flat key first, then nested traversal,
        so MITRE mapping works on either index layout.
        """
        if not isinstance(data, dict):
            return None
        if path in data:
            return _as_text(data[path]) if as_text else data[path]
        keys = path.split(".")
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return None
        return _as_text(value) if as_text else value

    @staticmethod
    def _coerce_ioc_list(raw) -> list[dict]:
        """Flatten IoCs from either schema into a list of dicts.

        Accepts the canonical flat list (``[{"type","value",...}]`` or ``["1.2.3.4"]``)
        AND the condensed threat_hunt_search shape, where IoCs are grouped by type
        (``{"ip": [{"value": "1.2.3.4"}], "hostname": [...]}``). Returns ``[]`` for
        anything else so a malformed analysis can never crash report generation.
        """
        result: list[dict] = []
        if not raw:
            return result
        if isinstance(raw, dict):
            for ioc_type, items in raw.items():
                if not isinstance(items, list):
                    continue
                for item in items:
                    if isinstance(item, dict):
                        entry = dict(item)
                        entry.setdefault("type", ioc_type)
                        result.append(entry)
                    elif isinstance(item, str):
                        result.append({"type": ioc_type, "value": item})
        elif isinstance(raw, list):
            for ioc in raw:
                if isinstance(ioc, dict):
                    result.append(ioc)
                elif isinstance(ioc, str):
                    result.append({"type": "unknown", "value": ioc})
        return result

    @staticmethod
    def _tactic_for(technique_id: str) -> str:
        """Resolve a technique ID to its Title-Case ATT&CK tactic, or 'Unknown'."""
        from src.clients.common.attack_mapping import tactics_for_technique

        tactics = tactics_for_technique(technique_id or "")
        return tactics[0] if tactics else "Unknown"

    @staticmethod
    def _synthesize_recommendations(report: dict) -> list[str]:
        """Build actionable next steps from the aggregated report when callers
        supplied none — so the report drives the hunt loop instead of dead-ending."""
        recs: list[str] = []
        if report.get("all_techniques"):
            tids = ", ".join(
                sorted({t.get("technique_id", "") for t in report["all_techniques"] if t.get("technique_id")})
            )
            recs.append(
                f"Hunt adjacent kill-chain stages for the identified techniques ({tids}) "
                "via hunt_adjacent_stages / get_host_activity_timeline until each is confirmed or excluded."
            )
        if report.get("affected_hosts"):
            hosts = ", ".join(h for h in report["affected_hosts"] if h)
            recs.append(f"Validate affected host(s) with live endpoint forensics (osquery_* or Velociraptor): {hosts}.")
        if report.get("affected_users"):
            users = ", ".join(u for u in report["affected_users"] if u)
            recs.append(f"Review authentication and privilege activity for user(s): {users}.")
        if report.get("severity") in ("critical", "high"):
            recs.append("Escalate per IR runbook and preserve volatile evidence before remediation.")
        if not recs:
            recs.append("Collect additional telemetry — current signal is insufficient for specific guidance.")
        return recs

    @staticmethod
    def _technique_ids_in(value: Any) -> set[str]:
        """Mine ATT&CK technique IDs (``T1003`` / ``T1003.008``) from a string, list,
        set, or dict (e.g. an IoC's tags / context, or a timeline event's technique).
        Lets a report built from investigation_id recover techniques that were stored
        as IoC tags via add_iocs_to_investigation / analyze_kill_chain_stage."""
        import re

        if value is None:
            return set()
        if isinstance(value, dict):
            text = " ".join(str(v) for v in value.values())
        elif isinstance(value, (list, set, tuple)):
            text = " ".join(str(v) for v in value)
        else:
            text = str(value)
        out: set[str] = set()
        for match in re.finditer(r"\bT(\d{4})(?:\.(\d{3}))?\b", text):
            tid = f"T{match.group(1)}"
            if match.group(2):
                tid += f".{match.group(2)}"
            out.add(tid)
        return out

    @staticmethod
    def _is_noise_timeline_event(event: Any) -> bool:
        """True for contentless auto-captured rows (e.g. container/heartbeat events) that
        rendered as a wall of 'Event unknown on unknown'. Keeps anything with a technique,
        a real host, a real event_type, or a meaningful summary."""
        if getattr(event, "mitre_technique", None):
            return False
        event_type = (getattr(event, "event_type", "") or "").lower()
        host = (getattr(event, "host", "") or "").lower()
        summary = (getattr(event, "summary", "") or "").lower()
        noise_type = event_type in ("", "unknown")
        noise_host = host in ("", "unknown")
        noise_summary = summary == "" or summary.startswith("event unknown")
        return noise_type and noise_host and noise_summary

    @staticmethod
    def _severity_rank(sev: str | None) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get((sev or "").lower(), 0)

    @classmethod
    def _max_severity(cls, *severities: str | None) -> str:
        """Return the highest-ranked severity among the inputs (default 'low')."""
        best = "low"
        for sev in severities:
            if cls._severity_rank(sev) > cls._severity_rank(best):
                best = (sev or "low").lower()
        return best

    @staticmethod
    def _scrub_and_cap_iocs(all_iocs: list[dict], per_type_cap: int = 25) -> tuple[list[dict], dict]:
        """De-noise the aggregated IoC list (WS-1c).

        Two problems this fixes in the report:
          1. Junk identity values — a stringified object captured as a user/hostname
             (e.g. auditd's nested ``user`` rendered as "{'selinux': {...}}") or a bare
             "unknown" — get dropped.
          2. Benign bulk-enumeration floods (e.g. 53 registry_key rows) inflate the
             headline and bury the ~12 curated attacker indicators. Each IoC type is
             capped at ``per_type_cap`` and the dropped count is recorded.

        Returns ``(kept, caps)`` where ``caps`` maps an IoC type to
        ``{"shown": n, "total": m}`` for any type that exceeded the cap.
        """
        identity_types = {"user", "hostname"}
        cleaned: list[dict] = []
        for ioc in all_iocs:
            t = ioc.get("type")
            v = str(ioc.get("value", ""))
            if t in identity_types and ("{" in v or "}" in v or v.strip().lower() in ("", "unknown")):
                continue
            cleaned.append(ioc)

        by_type: dict[str, list[dict]] = {}
        for ioc in cleaned:
            by_type.setdefault(ioc.get("type", "?"), []).append(ioc)

        kept: list[dict] = []
        caps: dict[str, dict] = {}
        for t, items in by_type.items():
            if len(items) > per_type_cap:
                caps[t] = {"shown": per_type_cap, "total": len(items)}
                kept.extend(items[:per_type_cap])
            else:
                kept.extend(items)
        return kept, caps

    def generate_investigation_report(
        self,
        analysis_results: list[dict],
        investigation_context: str,
        investigation_id: str | None = None,
    ) -> dict:
        """
        Generate a comprehensive investigation report from multiple analyses.

        Args:
            analysis_results: List of analysis results from multiple queries
            investigation_context: Context of the investigation
            investigation_id: When provided, the investigation's timeline is merged
                into the report and affected hosts/users are augmented from it.

        Returns:
            Comprehensive investigation report
        """
        report = {
            "report_id": f"IR-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "investigation_context": investigation_context,
            "executive_summary": "",
            "total_queries_executed": len(analysis_results),
            "all_iocs": [],
            "all_techniques": [],
            "affected_hosts": set(),
            "affected_users": set(),
            "timeline": [],
            "severity": "unknown",
            "recommendations": [],
        }

        # Normalize each analysis, tolerating BOTH the canonical analyze_search_results
        # schema (iocs_found / mitre_attack_techniques / severity_assessment /
        # recommended_followup) AND the condensed threat_hunt_search schema (iocs grouped
        # by type / mitre_techniques / summary.severity / recommended_followups). Without
        # this, passing hunt output straight in produced an empty, LOW-severity report.
        severities: list[str] = []
        for analysis in analysis_results:
            if not isinstance(analysis, dict):
                continue

            # IoCs — accept iocs_found (flat), iocs / piped_iocs (grouped-by-type).
            iocs = self._coerce_ioc_list(
                analysis.get("iocs_found") or analysis.get("iocs") or analysis.get("piped_iocs")
            )
            for ioc in iocs:
                if ioc not in report["all_iocs"]:
                    report["all_iocs"].append(ioc)
                if ioc.get("type") == "hostname":
                    report["affected_hosts"].add(ioc.get("value", ""))
                elif ioc.get("type") == "user":
                    report["affected_users"].add(ioc.get("value", ""))

            # MITRE techniques — accept the canonical key or the hunt's mitre_techniques.
            techniques = (
                analysis.get("mitre_attack_techniques")
                or analysis.get("mitre_techniques")
                or analysis.get("piped_mitre")
                or []
            )
            for technique in techniques:
                if isinstance(technique, str):
                    technique = {
                        "technique_id": technique,
                        "technique_name": technique,
                        "count": 1,
                    }
                if not isinstance(technique, dict):
                    continue
                technique = dict(technique)
                # Backfill the tactic from the curated ATT&CK map when missing or
                # "Unknown" — string/condensed techniques used to lose it entirely.
                if not technique.get("tactic") or technique.get("tactic") == "Unknown":
                    technique["tactic"] = self._tactic_for(technique.get("technique_id", ""))
                technique_id = technique.get("technique_id", "")
                existing = next((t for t in report["all_techniques"] if t.get("technique_id") == technique_id), None)
                if existing:
                    existing["count"] = existing.get("count", 0) + technique.get("count", 1)
                else:
                    report["all_techniques"].append(technique)

            # Severity — canonical key, top-level severity, or nested summary.severity.
            summary = analysis.get("summary") if isinstance(analysis.get("summary"), dict) else {}
            severities.append(
                analysis.get("severity_assessment") or analysis.get("severity") or summary.get("severity") or "low"
            )

            # Recommendations — canonical or the hunt's pluralized key.
            report["recommendations"].extend(
                analysis.get("recommended_followup")
                or analysis.get("recommended_followups")
                or analysis.get("recommendations")
                or []
            )

        # Merge the investigation timeline (populated by ES/osquery/Chainsaw/Wireshark)
        # when an investigation is in scope, so the report reflects the chronology
        # instead of returning an empty timeline. Also mine ATT&CK techniques from state
        # (timeline + IoC tags) so a report built from investigation_id alone is not empty.
        investigation = None
        state_technique_ids: set[str] = set()
        if investigation_id is not None:
            from src.storage.auto_capture import get_client

            try:
                investigation = get_client()._get_investigation(investigation_id)
            except Exception:
                investigation = None
            if investigation is not None and getattr(investigation, "timeline", None):
                # Benign VR forensic rows (velociraptor + info severity) are emitted per
                # bulk-artefact row — scheduled tasks / shimcache — and flood the report
                # timeline (OBS21), often tagged with a technique so they look like signal.
                # Keep every non-VR / non-info event; cap the benign VR rows.
                timeline_signal: list[dict] = []
                timeline_benign_vr: list[dict] = []
                for event in investigation.timeline:
                    # NOTE: technique roll-up is deferred to the KEPT rows below — counting it
                    # here would let a benign VR row that is later suppressed by the cap still
                    # inflate the report's techniques and derived severity (Codex P2).
                    # Count real hosts/users toward scope (even on rows we later drop), but
                    # never let the literal "unknown" placeholder pollute affected_hosts.
                    if event.host and str(event.host).lower() != "unknown":
                        report["affected_hosts"].add(event.host)
                    if event.user and str(event.user).lower() != "unknown":
                        report["affected_users"].add(event.user)
                    # Drop pure-noise rows (container/heartbeat auto-captures) so the report
                    # timeline isn't a wall of "Event unknown on unknown" (Red #4).
                    if self._is_noise_timeline_event(event):
                        continue
                    src = event.source.value if hasattr(event.source, "value") else str(event.source)
                    sev_obj = getattr(event, "severity", None)
                    sev = (sev_obj.value if hasattr(sev_obj, "value") else str(sev_obj or "")).lower()
                    row = {
                        "timestamp": event.timestamp.isoformat(),
                        "source": src,
                        "tool": event.tool,
                        "event_type": event.event_type,
                        "summary": event.summary,
                        "host": event.host,
                        "user": event.user,
                        "mitre_technique": event.mitre_technique,
                    }
                    (timeline_benign_vr if (src == "velociraptor" and sev == "info") else timeline_signal).append(row)

                _REPORT_VR_CAP = 15
                suppressed = max(0, len(timeline_benign_vr) - _REPORT_VR_CAP)
                report["timeline"] = sorted(
                    timeline_signal + timeline_benign_vr[:_REPORT_VR_CAP], key=lambda r: r["timestamp"]
                )
                if suppressed:
                    report["benign_vr_timeline_suppressed"] = suppressed
                # Roll techniques up from the KEPT timeline rows only, so suppressed benign VR
                # rows don't contribute techniques/severity the report never shows.
                for row in report["timeline"]:
                    if row.get("mitre_technique"):
                        state_technique_ids.update(self._technique_ids_in(row["mitre_technique"]))

            # Merge the investigation's FULL stored IoC set (not just the timeline) so the report
            # reflects every IoC captured across the hunt via add_iocs_to_investigation /
            # auto-capture — fixes the "report shows 5 IoCs while N were stored" under-aggregation.
            # Also mine technique IDs from each IoC's tags/context (Red #4).
            if investigation is not None:
                seen = {(i.get("type"), i.get("value")) for i in report["all_iocs"]}
                collection = getattr(investigation, "iocs", None)
                for ioc in getattr(collection, "iocs", []) or []:
                    ioc_type = ioc.type.value if hasattr(ioc.type, "value") else str(ioc.type)
                    state_technique_ids.update(self._technique_ids_in(getattr(ioc, "tags", None)))
                    state_technique_ids.update(self._technique_ids_in(getattr(ioc, "context", None)))
                    key = (ioc_type, ioc.value)
                    if key in seen:
                        continue
                    seen.add(key)
                    report["all_iocs"].append({"type": ioc_type, "value": ioc.value})
                    if ioc_type == "hostname":
                        report["affected_hosts"].add(ioc.value)
                    elif ioc_type == "user":
                        report["affected_users"].add(ioc.value)

        # Fold technique IDs mined from investigation state into all_techniques (Red #4):
        # without this, a report built from investigation_id alone had all_techniques == [].
        for tid in sorted(state_technique_ids):
            if any(t.get("technique_id") == tid for t in report["all_techniques"]):
                continue
            report["all_techniques"].append(
                {"technique_id": tid, "technique_name": tid, "tactic": self._tactic_for(tid), "count": 1}
            )

        # De-noise (WS-1c): drop dict-ish/unknown identity values and cap each IoC
        # type so a benign bulk-enumeration flood can't bury the curated attacker set
        # or inflate the headline ("599 IoCs / 83 users"). Curated attacker sets are
        # small, so a generous per-type cap keeps every real indicator.
        report["all_iocs"], report["ioc_caps"] = self._scrub_and_cap_iocs(report["all_iocs"])
        report["affected_users"] = {
            u
            for u in report["affected_users"]
            if "{" not in str(u) and "}" not in str(u) and str(u).strip().lower() not in ("", "unknown")
        }
        report["affected_hosts"] = {h for h in report["affected_hosts"] if "{" not in str(h) and "}" not in str(h)}

        # Convert sets to lists for JSON serialization
        report["affected_hosts"] = list(report["affected_hosts"])
        report["affected_users"] = list(report["affected_users"])

        # Determine overall severity (Red #2). Take the HIGHEST of:
        #   (a) the severities each analysis reported,
        #   (b) a technique/IoC-derived assessment over the AGGREGATED set, and
        #   (c) the investigation's own assigned severity (a FLOOR — never report below it).
        # Previously a report built from investigation_id alone had empty `severities` and
        # defaulted to LOW even on a HIGH case full of credential-access techniques.
        analysis_sev = self._max_severity(*severities) if severities else "low"
        derived_sev = self._assess_severity(
            total_hits=len(report["timeline"]) or len(report["all_iocs"]),
            iocs=report["all_iocs"],
            techniques=report["all_techniques"],
        )
        floor_sev = "low"
        if investigation is not None:
            sev_obj = getattr(getattr(investigation, "manifest", None), "severity", None)
            if sev_obj is not None:
                floor_sev = getattr(sev_obj, "value", None) or (sev_obj if isinstance(sev_obj, str) else "low")
        report["severity"] = self._max_severity(analysis_sev, derived_sev, floor_sev)

        # Synthesize next steps when callers supplied none, so the report drives
        # the hunt loop instead of dead-ending at "report = done".
        if not report["recommendations"]:
            report["recommendations"] = self._synthesize_recommendations(report)

        # Structured headline (one-liner, at-a-glance) + prose executive summary.
        # Both frameworks from the report's own evidence, whether or not the investigating model
        # called the framework guide tools.
        # Hard bound: report values come from logs an attacker can write, and the frameworks are
        # an addition to the report, so a failure there never costs the analyst the report itself.
        try:
            report["pyramid_of_pain"] = pyramid_of_pain(report["all_iocs"], report["all_techniques"])
            report["diamond_model"] = diamond_model(
                report["all_iocs"], report["all_techniques"], report["affected_hosts"], report["affected_users"]
            )
        except Exception as exc:  # noqa: BLE001 - see above
            unavailable = {"error": f"could not be built from this evidence ({type(exc).__name__})"}
            report["pyramid_of_pain"] = unavailable
            report["diamond_model"] = unavailable
        report["headline"] = self._summary_headline(report)
        report["executive_summary"] = self._generate_executive_summary(report)

        return report

    def _summary_headline(self, report: dict) -> str:
        """One-line structured headline (kept for at-a-glance scanning / back-compat)."""
        summary_parts = []

        # Severity statement
        summary_parts.append(f"SEVERITY: {report['severity'].upper()}")

        # Scope statement
        if report["affected_hosts"]:
            summary_parts.append(f"Affected {len(report['affected_hosts'])} host(s)")

        if report["affected_users"]:
            summary_parts.append(f"Involving {len(report['affected_users'])} user account(s)")

        # IoC summary
        if report["all_iocs"]:
            ioc_types = {}
            for ioc in report["all_iocs"]:
                ioc_types[ioc["type"]] = ioc_types.get(ioc["type"], 0) + 1

            ioc_summary = ", ".join([f"{count} {ioc_type}(s)" for ioc_type, count in ioc_types.items()])
            summary_parts.append(f"Identified: {ioc_summary}")

        # MITRE ATT&CK summary
        if report["all_techniques"]:
            # Tolerate techniques that lack a tactic (e.g. condensed/string-derived ones).
            tactics = {t.get("tactic", "Unknown") for t in report["all_techniques"] if isinstance(t, dict)}
            summary_parts.append(f"MITRE ATT&CK Tactics: {', '.join(sorted(tactics))}")

        return " | ".join(summary_parts)

    def _generate_executive_summary(self, report: dict) -> str:
        """Prose executive summary — deterministic (no model calls), multi-sentence narrative."""
        sev = report["severity"].upper()
        ctx = (report.get("investigation_context") or "").strip() or "the activity under investigation"
        sentences = [f"This {sev}-severity investigation covers {ctx}."]

        # Scope
        scope = []
        hosts = [h for h in report.get("affected_hosts", []) if h]
        if hosts:
            shown = ", ".join(sorted(hosts)[:5])
            scope.append(f"{len(hosts)} host(s) ({shown}{'…' if len(hosts) > 5 else ''})")
        if report.get("affected_users"):
            scope.append(f"{len(report['affected_users'])} user account(s)")
        if scope:
            sentences.append("Affected scope: " + "; ".join(scope) + ".")

        # IoCs
        if report.get("all_iocs"):
            ioc_types: dict[str, int] = {}
            for ioc in report["all_iocs"]:
                t = ioc.get("type", "?")
                ioc_types[t] = ioc_types.get(t, 0) + 1
            breakdown = ", ".join(f"{c} {t}(s)" for t, c in sorted(ioc_types.items(), key=lambda kv: -kv[1]))
            ioc_sentence = f"{len(report['all_iocs'])} indicator(s) of compromise were identified ({breakdown})"
            caps = report.get("ioc_caps") or {}
            if caps:
                capped = "; ".join(f"{t}: showing {c['shown']} of {c['total']}" for t, c in sorted(caps.items()))
                ioc_sentence += f" — high-volume types capped ({capped})"
            sentences.append(ioc_sentence + ".")

        # MITRE ATT&CK
        if report.get("all_techniques"):
            tactics = sorted({t.get("tactic", "Unknown") for t in report["all_techniques"] if isinstance(t, dict)})
            tids = sorted(
                {
                    t.get("technique_id", "")
                    for t in report["all_techniques"]
                    if isinstance(t, dict) and t.get("technique_id")
                }
            )
            line = f"Activity maps to MITRE ATT&CK tactic(s) {', '.join(tactics)}"
            if tids:
                line += f" (techniques {', '.join(tids[:8])}{'…' if len(tids) > 8 else ''})"
            sentences.append(line + ".")

        # Timeline span
        tl = report.get("timeline") or []
        if tl:
            sentences.append(
                f"The merged timeline spans {len(tl)} event(s) from {tl[0].get('timestamp', '?')} to {tl[-1].get('timestamp', '?')}."
            )

        # Recommendations
        recs = report.get("recommendations") or []
        if recs:
            top = "; ".join(str(r) for r in recs[:3])
            sentences.append(f"Recommended next actions: {top}.")

        return " ".join(sentences)
