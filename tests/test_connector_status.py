"""Tests for connector registry and system status reporting."""

import json


def test_system_status_reports_connectors_without_secret_values(monkeypatch, tmp_path):
    from src.config import connectors
    from src.version import __version__

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    hunting_dir = tmp_path / "hunting"
    hunting_dir.mkdir()
    tshark_path = tmp_path / "tshark"
    tshark_path.write_text("#!/bin/sh\n")

    monkeypatch.setenv("ELASTICSEARCH_HOSTS", "https://es.example:9200")
    monkeypatch.setenv("ELASTICSEARCH_API_KEY", "super-secret-api-key")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "super-secret-vt-key")
    monkeypatch.setenv("MISP_URL", "https://misp.example")

    monkeypatch.setattr(connectors, "get_rules_dir", lambda: rules_dir)
    monkeypatch.setattr(connectors, "get_toml_rules_dir", lambda: None)
    monkeypatch.setattr(connectors, "get_hunting_rules_dir", lambda: hunting_dir)
    monkeypatch.setattr(connectors, "get_chainsaw_dir", lambda: None)
    monkeypatch.setattr(
        connectors, "get_binary_path", lambda name, env_var=None, subdir=None: tshark_path if name == "tshark" else None
    )

    status = connectors.get_system_status(engine_type="elasticsearch")

    assert status["server"]["name"] == "crowdsentinel-mcp-server"
    assert status["server"]["version"] == __version__
    assert status["engine"]["type"] == "elasticsearch"
    assert status["summary"]["total_connectors"] >= 7
    assert status["connectors"]["search"]["status"] == "configured"
    assert status["connectors"]["detection_rules"]["status"] == "available"
    assert status["connectors"]["esql_hunting_rules"]["status"] == "available"
    assert status["connectors"]["wireshark"]["status"] == "available"
    assert status["connectors"]["threat_intel"]["status"] == "configured"
    assert status["connectors"]["misp"]["status"] == "degraded"

    rendered = json.dumps(status)
    assert "super-secret-api-key" not in rendered
    assert "super-secret-vt-key" not in rendered


def test_available_capabilities_are_grouped_by_category(monkeypatch, tmp_path):
    from src.config import connectors

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()

    monkeypatch.setattr(connectors, "get_rules_dir", lambda: rules_dir)
    monkeypatch.setattr(connectors, "get_toml_rules_dir", lambda: None)
    monkeypatch.setattr(connectors, "get_hunting_rules_dir", lambda: None)
    monkeypatch.setattr(connectors, "get_chainsaw_dir", lambda: None)
    monkeypatch.setattr(connectors, "get_binary_path", lambda name, env_var=None, subdir=None: None)

    capabilities = connectors.list_available_capabilities(engine_type="elasticsearch")

    assert "siem" in capabilities["categories"]
    assert "detection" in capabilities["categories"]
    assert capabilities["categories"]["detection"]["available"] is True
    assert "detection_rules" in capabilities["categories"]["detection"]["connectors"]
