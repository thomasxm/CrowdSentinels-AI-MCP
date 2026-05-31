"""Tests for system status MCP tools."""


class DummyMCP:
    def __init__(self):
        self.tools = {}

    def tool(self):
        def decorator(func):
            self.tools[func.__name__] = func
            return func

        return decorator


def test_status_tools_register_system_status_and_capabilities(monkeypatch):
    from src.tools import status_tools
    from src.tools.status_tools import StatusTools

    monkeypatch.setattr(
        status_tools,
        "get_system_status",
        lambda engine_type, include_details=True: {
            "engine": {"type": engine_type},
            "summary": {"total_connectors": 1},
            "details_included": include_details,
        },
    )
    monkeypatch.setattr(
        status_tools,
        "list_available_capabilities",
        lambda engine_type: {"engine": engine_type, "categories": {"siem": {"available": True}}},
    )

    mcp = DummyMCP()
    StatusTools(engine_type="opensearch").register_tools(mcp)

    assert set(mcp.tools) == {"get_system_status", "list_available_capabilities"}
    assert mcp.tools["get_system_status"](include_details=False)["engine"]["type"] == "opensearch"
    assert mcp.tools["get_system_status"](include_details=False)["details_included"] is False
    assert mcp.tools["list_available_capabilities"]()["categories"]["siem"]["available"] is True
