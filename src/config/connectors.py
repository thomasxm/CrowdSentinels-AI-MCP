"""Connector registry and local readiness checks.

The checks in this module are intentionally read-only and local. They report
configuration and dependency readiness without opening SIEM, CTI, or case
management network connections.
"""

from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.paths import (
    get_binary_path,
    get_chainsaw_dir,
    get_hunting_rules_dir,
    get_rules_dir,
    get_toml_rules_dir,
    get_user_data_dir,
)
from src.version import __version__

STATUS_AVAILABLE = "available"
STATUS_CONFIGURED = "configured"
STATUS_DEGRADED = "degraded"
STATUS_MISSING = "missing"
STATUS_DISABLED = "disabled"

READY_STATUSES = {STATUS_AVAILABLE, STATUS_CONFIGURED}


@dataclass(frozen=True)
class ConnectorStatus:
    """Readiness state for one CrowdSentinel connector or capability."""

    id: str
    name: str
    category: str
    status: str
    summary: str
    required: bool = False
    configured: bool = False
    capabilities: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    remediation: str | None = None

    @property
    def available(self) -> bool:
        return self.status in READY_STATUSES

    def as_dict(self, include_details: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "status": self.status,
            "available": self.available,
            "configured": self.configured,
            "required": self.required,
            "summary": self.summary,
            "capabilities": list(self.capabilities),
        }
        if self.remediation:
            payload["remediation"] = self.remediation
        if include_details:
            payload["details"] = dict(self.details)
        return payload


def _env_is_set(name: str) -> bool:
    return bool(os.environ.get(name))


def _path_status(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {"configured": False, "exists": False}
    return {
        "configured": True,
        "exists": path.exists(),
        "path": str(path),
    }


def _configured_env_vars(names: list[str]) -> list[str]:
    """Return only configured variable names, never their values."""

    return [name for name in names if _env_is_set(name)]


def _check_search(engine_type: str) -> ConnectorStatus:
    prefix = engine_type.upper()
    host_var = f"{prefix}_HOSTS"
    auth_vars = [
        f"{prefix}_API_KEY",
        f"{prefix}_USERNAME",
        f"{prefix}_PASSWORD",
        f"{prefix}_BEARER_TOKEN",
        "ELASTICSEARCH_CLOUD_ID",
        "CLOUD_ID",
    ]
    configured_vars = _configured_env_vars([host_var, *auth_vars])

    if _env_is_set(host_var) or _env_is_set("ELASTICSEARCH_CLOUD_ID") or _env_is_set("CLOUD_ID"):
        return ConnectorStatus(
            id="search",
            name=f"{engine_type.title()} search backend",
            category="siem",
            status=STATUS_CONFIGURED,
            required=True,
            configured=True,
            summary="Search backend configuration is present; live connectivity is checked when the client starts.",
            capabilities=[
                "cluster health",
                "index discovery",
                "document search",
                "threat hunting",
                "EQL",
                "ES|QL" if engine_type == "elasticsearch" else "OpenSearch queries",
            ],
            details={
                "engine_type": engine_type,
                "configured_env_vars": configured_vars,
                "live_check": "not_run",
            },
        )

    return ConnectorStatus(
        id="search",
        name=f"{engine_type.title()} search backend",
        category="siem",
        status=STATUS_DEGRADED,
        required=True,
        configured=False,
        summary=f"No {host_var} or cloud ID configured; server will fall back to its local default endpoint.",
        capabilities=["cluster health", "index discovery", "document search", "threat hunting"],
        details={
            "engine_type": engine_type,
            "default_endpoint": "https://localhost:9200",
            "configured_env_vars": configured_vars,
            "live_check": "not_run",
        },
        remediation=f'Set {host_var}="http(s)://your-search-host:9200" and appropriate credentials.',
    )


def _check_detection_rules() -> ConnectorStatus:
    rules_dir = get_rules_dir()
    toml_rules_dir = get_toml_rules_dir()
    configured = rules_dir is not None or toml_rules_dir is not None

    if configured:
        return ConnectorStatus(
            id="detection_rules",
            name="Detection rules",
            category="detection",
            status=STATUS_AVAILABLE,
            configured=True,
            summary="Detection rules are available.",
            capabilities=["rule listing", "rule execution", "MITRE mapping"],
            details={
                "rules_dir": _path_status(rules_dir),
                "toml_rules_dir": _path_status(toml_rules_dir),
            },
        )

    return ConnectorStatus(
        id="detection_rules",
        name="Detection rules",
        category="detection",
        status=STATUS_MISSING,
        configured=False,
        summary="Detection rules were not found.",
        capabilities=["rule listing", "rule execution", "MITRE mapping"],
        details={
            "rules_dir": _path_status(rules_dir),
            "toml_rules_dir": _path_status(toml_rules_dir),
        },
        remediation="Run crowdsentinel setup or set CROWDSENTINEL_RULES_DIR / CROWDSENTINEL_TOML_RULES_DIR.",
    )


def _check_esql_hunting(engine_type: str) -> ConnectorStatus:
    if engine_type != "elasticsearch":
        return ConnectorStatus(
            id="esql_hunting_rules",
            name="ES|QL hunting rules",
            category="detection",
            status=STATUS_DISABLED,
            configured=False,
            summary="ES|QL hunting is Elasticsearch-only.",
            capabilities=["curated ES|QL hunts"],
            details={"engine_type": engine_type},
        )

    hunting_dir = get_hunting_rules_dir()
    if hunting_dir is not None:
        return ConnectorStatus(
            id="esql_hunting_rules",
            name="ES|QL hunting rules",
            category="detection",
            status=STATUS_AVAILABLE,
            configured=True,
            summary="ES|QL hunting rules are available.",
            capabilities=["curated ES|QL hunts", "adaptive index discovery"],
            details={"hunting_rules_dir": _path_status(hunting_dir)},
        )

    return ConnectorStatus(
        id="esql_hunting_rules",
        name="ES|QL hunting rules",
        category="detection",
        status=STATUS_MISSING,
        configured=False,
        summary="ES|QL hunting rules were not found.",
        capabilities=["curated ES|QL hunts", "adaptive index discovery"],
        details={"hunting_rules_dir": _path_status(hunting_dir)},
        remediation="Set CROWDSENTINEL_HUNTING_DIR or install bundled detection-rules/hunting data.",
    )


def _check_chainsaw() -> ConnectorStatus:
    chainsaw_dir = get_chainsaw_dir()
    chainsaw_binary = get_binary_path("chainsaw", env_var="CHAINSAW_PATH", subdir="chainsaw")
    sigma_path_raw = os.environ.get("CHAINSAW_SIGMA_PATH")
    sigma_path = Path(sigma_path_raw) if sigma_path_raw else (chainsaw_dir / "sigma" if chainsaw_dir else None)

    if chainsaw_binary:
        status = STATUS_AVAILABLE if sigma_path and sigma_path.exists() else STATUS_DEGRADED
        summary = (
            "Chainsaw binary is available with Sigma rules."
            if status == STATUS_AVAILABLE
            else "Chainsaw binary is available, but Sigma rules were not found."
        )
        return ConnectorStatus(
            id="chainsaw",
            name="Chainsaw EVTX hunting",
            category="endpoint",
            status=status,
            configured=True,
            summary=summary,
            capabilities=["EVTX hunting", "Sigma rule execution", "keyword search"],
            details={
                "binary": _path_status(chainsaw_binary),
                "chainsaw_dir": _path_status(chainsaw_dir),
                "sigma_rules": _path_status(sigma_path),
                "configured_env_vars": _configured_env_vars(["CHAINSAW_PATH", "CHAINSAW_SIGMA_PATH"]),
            },
            remediation="Set CHAINSAW_SIGMA_PATH or run crowdsentinel setup." if status == STATUS_DEGRADED else None,
        )

    return ConnectorStatus(
        id="chainsaw",
        name="Chainsaw EVTX hunting",
        category="endpoint",
        status=STATUS_MISSING,
        configured=False,
        summary="Chainsaw binary was not found.",
        capabilities=["EVTX hunting", "Sigma rule execution", "keyword search"],
        details={
            "binary": _path_status(chainsaw_binary),
            "chainsaw_dir": _path_status(chainsaw_dir),
            "configured_env_vars": _configured_env_vars(["CHAINSAW_PATH", "CHAINSAW_SIGMA_PATH"]),
        },
        remediation="Run crowdsentinel setup or set CHAINSAW_PATH.",
    )


def _check_wireshark() -> ConnectorStatus:
    tshark = get_binary_path("tshark", env_var="TSHARK_PATH")
    if tshark:
        return ConnectorStatus(
            id="wireshark",
            name="Wireshark/TShark PCAP analysis",
            category="network",
            status=STATUS_AVAILABLE,
            configured=True,
            summary="TShark is available for PCAP analysis.",
            capabilities=["PCAP overview", "beaconing detection", "session tracking", "IoC extraction"],
            details={
                "tshark": _path_status(tshark),
                "configured_env_vars": _configured_env_vars(["TSHARK_PATH"]),
            },
        )

    return ConnectorStatus(
        id="wireshark",
        name="Wireshark/TShark PCAP analysis",
        category="network",
        status=STATUS_MISSING,
        configured=False,
        summary="TShark was not found.",
        capabilities=["PCAP overview", "beaconing detection", "session tracking", "IoC extraction"],
        details={
            "tshark": _path_status(tshark),
            "configured_env_vars": _configured_env_vars(["TSHARK_PATH"]),
        },
        remediation="Install tshark/wireshark-cli or set TSHARK_PATH.",
    )


def _check_velociraptor() -> ConnectorStatus:
    config_raw = os.environ.get("VELOCIRAPTOR_API_CONFIG")
    if not config_raw:
        return ConnectorStatus(
            id="velociraptor",
            name="Velociraptor endpoint forensics",
            category="endpoint",
            status=STATUS_DISABLED,
            configured=False,
            summary="Velociraptor is disabled because VELOCIRAPTOR_API_CONFIG is not set.",
            capabilities=["endpoint triage", "artifact collection", "fleet hunts", "SIEM correlation"],
            details={"configured_env_vars": []},
            remediation="Set VELOCIRAPTOR_API_CONFIG to enable Velociraptor tools.",
        )

    config_path = Path(config_raw)
    if config_path.exists():
        return ConnectorStatus(
            id="velociraptor",
            name="Velociraptor endpoint forensics",
            category="endpoint",
            status=STATUS_CONFIGURED,
            configured=True,
            summary="Velociraptor API config is present; live connectivity is checked when tools run.",
            capabilities=["endpoint triage", "artifact collection", "fleet hunts", "SIEM correlation"],
            details={
                "api_config": _path_status(config_path),
                "configured_env_vars": ["VELOCIRAPTOR_API_CONFIG"],
                "live_check": "not_run",
            },
        )

    return ConnectorStatus(
        id="velociraptor",
        name="Velociraptor endpoint forensics",
        category="endpoint",
        status=STATUS_DEGRADED,
        configured=True,
        summary="VELOCIRAPTOR_API_CONFIG is set, but the file does not exist.",
        capabilities=["endpoint triage", "artifact collection", "fleet hunts", "SIEM correlation"],
        details={
            "api_config": _path_status(config_path),
            "configured_env_vars": ["VELOCIRAPTOR_API_CONFIG"],
        },
        remediation="Fix VELOCIRAPTOR_API_CONFIG to point at a readable client config file.",
    )


def _check_osquery() -> ConnectorStatus:
    """osquery side tool: Fleet env > local osqueryi binary. Socket-free (env/which only)."""
    fleet_url = os.environ.get("OSQUERY_FLEET_URL")
    fleet_token = os.environ.get("OSQUERY_FLEET_TOKEN")
    binary = shutil.which(os.environ.get("OSQUERY_BIN", "osqueryi"))
    caps = ["live SQL telemetry", "process/socket/user state", "SIEM confirmation source"]

    if fleet_url and fleet_token:
        return ConnectorStatus(
            id="osquery",
            name="osquery telemetry",
            category="endpoint",
            status=STATUS_CONFIGURED,
            configured=True,
            summary="osquery Fleet endpoint configured; live connectivity checked when tools run.",
            capabilities=caps,
            details={"mode": "fleet", "configured_env_vars": ["OSQUERY_FLEET_URL", "OSQUERY_FLEET_TOKEN"]},
        )
    if binary:
        return ConnectorStatus(
            id="osquery",
            name="osquery telemetry",
            category="endpoint",
            status=STATUS_AVAILABLE,
            configured=True,
            summary="Local osqueryi binary found; read-only SQL telemetry available.",
            capabilities=caps,
            details={"mode": "local", "binary": binary, "configured_env_vars": []},
        )
    return ConnectorStatus(
        id="osquery",
        name="osquery telemetry",
        category="endpoint",
        status=STATUS_DISABLED,
        configured=False,
        summary="osquery disabled: no OSQUERY_FLEET_URL/OSQUERY_FLEET_TOKEN and no osqueryi binary.",
        capabilities=caps,
        details={"mode": "unavailable", "configured_env_vars": []},
        remediation="Install osqueryi or set OSQUERY_FLEET_URL + OSQUERY_FLEET_TOKEN.",
    )


def _check_threat_intel() -> ConnectorStatus:
    provider_vars = {
        "abuseipdb": "ABUSEIPDB_API_KEY",
        "virustotal": "VIRUSTOTAL_API_KEY",
        "threatfox": "THREATFOX_API_KEY",
    }
    configured_providers = [provider for provider, var in provider_vars.items() if _env_is_set(var)]
    configured_vars = _configured_env_vars(list(provider_vars.values()))

    if configured_providers:
        return ConnectorStatus(
            id="threat_intel",
            name="Threat intelligence enrichment",
            category="cti",
            status=STATUS_CONFIGURED,
            configured=True,
            summary="Threat intelligence providers are configured.",
            capabilities=["IoC enrichment", "provider verdict aggregation", "investigation enrichment"],
            details={
                "configured_providers": configured_providers,
                "always_available_providers": ["shodan_internetdb"],
                "configured_env_vars": configured_vars,
                "live_check": "not_run",
            },
        )

    return ConnectorStatus(
        id="threat_intel",
        name="Threat intelligence enrichment",
        category="cti",
        status=STATUS_AVAILABLE,
        configured=False,
        summary="Shodan InternetDB enrichment is available without an API key; additional providers are not configured.",
        capabilities=["IoC enrichment", "provider verdict aggregation", "investigation enrichment"],
        details={
            "configured_providers": [],
            "always_available_providers": ["shodan_internetdb"],
            "configured_env_vars": configured_vars,
            "live_check": "not_run",
        },
        remediation="Set VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, or THREATFOX_API_KEY for broader enrichment.",
    )


def _check_misp() -> ConnectorStatus:
    has_url = _env_is_set("MISP_URL")
    has_key = _env_is_set("MISP_API_KEY")
    configured_vars = _configured_env_vars(["MISP_URL", "MISP_API_KEY", "MISP_VERIFY_CERTS"])

    if has_url and has_key:
        return ConnectorStatus(
            id="misp",
            name="MISP threat sharing",
            category="cti",
            status=STATUS_CONFIGURED,
            configured=True,
            summary="MISP live integration is configured; offline MISP export is always available.",
            capabilities=["MISP JSON export", "MISP event push", "MISP attribute search"],
            details={
                "configured_env_vars": configured_vars,
                "live_check": "not_run",
            },
        )

    if has_url or has_key:
        return ConnectorStatus(
            id="misp",
            name="MISP threat sharing",
            category="cti",
            status=STATUS_DEGRADED,
            configured=True,
            summary="MISP is partially configured; live push/search needs both MISP_URL and MISP_API_KEY.",
            capabilities=["MISP JSON export", "MISP event push", "MISP attribute search"],
            details={"configured_env_vars": configured_vars},
            remediation="Set both MISP_URL and MISP_API_KEY.",
        )

    return ConnectorStatus(
        id="misp",
        name="MISP threat sharing",
        category="cti",
        status=STATUS_DISABLED,
        configured=False,
        summary="MISP live integration is disabled; offline MISP JSON export remains available.",
        capabilities=["MISP JSON export", "MISP event push", "MISP attribute search"],
        details={"configured_env_vars": configured_vars},
        remediation="Set MISP_URL and MISP_API_KEY to enable live MISP operations.",
    )


def _check_investigation_storage() -> ConnectorStatus:
    # Read-only probe: never create the directory during a status/doctor check.
    # It is created on first real use (setup, client init, first investigation).
    data_dir = get_user_data_dir(create=False)
    return ConnectorStatus(
        id="investigation_storage",
        name="Investigation state storage",
        category="case",
        status=STATUS_AVAILABLE,
        required=True,
        configured=True,
        summary="Investigation state storage directory is available.",
        capabilities=["persistent investigations", "IoC sharing", "exports", "timeline state"],
        details={"data_dir": _path_status(data_dir)},
    )


def build_connector_statuses(engine_type: str = "elasticsearch") -> list[ConnectorStatus]:
    """Build the local connector readiness list."""

    normalized_engine = engine_type.lower()
    if normalized_engine not in {"elasticsearch", "opensearch"}:
        raise ValueError("engine_type must be 'elasticsearch' or 'opensearch'")

    return [
        _check_search(normalized_engine),
        _check_detection_rules(),
        _check_esql_hunting(normalized_engine),
        _check_chainsaw(),
        _check_wireshark(),
        _check_velociraptor(),
        _check_osquery(),
        _check_threat_intel(),
        _check_misp(),
        _check_investigation_storage(),
    ]


def _summarize(statuses: list[ConnectorStatus]) -> dict[str, Any]:
    counts = {
        STATUS_AVAILABLE: 0,
        STATUS_CONFIGURED: 0,
        STATUS_DEGRADED: 0,
        STATUS_MISSING: 0,
        STATUS_DISABLED: 0,
    }
    for status in statuses:
        counts[status.status] = counts.get(status.status, 0) + 1

    attention_required = [
        status.id
        for status in statuses
        if status.status in {STATUS_DEGRADED, STATUS_MISSING} and (status.required or status.configured)
    ]
    return {
        "total_connectors": len(statuses),
        "ready_connectors": sum(1 for status in statuses if status.available),
        "attention_required": attention_required,
        "counts": counts,
    }


def get_system_status(engine_type: str = "elasticsearch", include_details: bool = True) -> dict[str, Any]:
    """Return local system and connector readiness status."""

    statuses = build_connector_statuses(engine_type=engine_type)
    normalized_engine = engine_type.lower()
    return {
        "server": {
            "name": "crowdsentinel-mcp-server",
            "version": __version__,
        },
        "engine": {
            "type": normalized_engine,
        },
        "runtime": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "summary": _summarize(statuses),
        "connectors": {status.id: status.as_dict(include_details=include_details) for status in statuses},
        "workflow_hint": {
            "next_step": "Use degraded or missing connector remediation before starting a full investigation.",
            "instruction": "Run crowdsentinel doctor -o table for a human-readable readiness view.",
        },
    }


def list_available_capabilities(engine_type: str = "elasticsearch") -> dict[str, Any]:
    """Return capabilities grouped by connector category."""

    statuses = build_connector_statuses(engine_type=engine_type)
    categories: dict[str, dict[str, Any]] = {}
    for status in statuses:
        category = categories.setdefault(
            status.category,
            {
                "available": False,
                "connectors": [],
                "capabilities": [],
            },
        )
        category["connectors"].append(status.id)
        if status.available:
            category["available"] = True
            category["capabilities"].extend(status.capabilities)

    for category in categories.values():
        category["capabilities"] = sorted(set(category["capabilities"]))

    return {
        "engine": engine_type.lower(),
        "categories": categories,
    }
