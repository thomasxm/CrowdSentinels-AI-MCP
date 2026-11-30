"""Red #1 — field-population guard in SchemaTools.

get_field_mapping/detect_schema_for_index returned a mapped field (e.g.
winlog.event_data.CommandLine) that is NULL for 100% of docs on some winlogbeat feeds
(data only in `message`). Field-filtered queries then silently FALSE-NEGATIVE. The guard
samples the index and warns + recommends the `message` fallback when the field is unpopulated.
"""

from src.tools.schema_resources import SchemaTools


class FakeES:
    """Minimal stand-in: returns `present` for any query containing an `exists` clause
    (top-level OR nested in a bool for event-type scoping), `total` otherwise."""

    def __init__(self, present, total):
        self.present = present
        self.total = total

    def search_documents(self, index, body, raw=False):
        import json

        has_exists = '"exists"' in json.dumps(body.get("query", {}))
        n = self.present if has_exists else self.total
        return {"hits": {"total": {"value": n}}}


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self, *a, **k):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn

        return deco

    def resource(self, *a, **k):
        def deco(fn):
            return fn

        return deco


def test_field_population_flags_unpopulated():
    st = SchemaTools(FakeES(present=0, total=500))
    pop = st._field_population("winlogbeat-*", "winlog.event_data.CommandLine")
    assert pop is not None
    assert pop["populated"] is False
    assert pop["docs_total"] == 500
    assert pop["docs_with_field"] == 0


def test_field_population_flags_populated():
    st = SchemaTools(FakeES(present=480, total=500))
    pop = st._field_population("x-*", "process.command_line")
    assert pop["populated"] is True
    assert pop["ratio"] >= 0.9


def test_field_population_none_without_client():
    assert SchemaTools(None)._field_population("x-*", "f") is None


def test_field_population_none_on_empty_index():
    assert SchemaTools(FakeES(present=0, total=0))._field_population("x-*", "f") is None


def test_get_field_mapping_warns_on_unpopulated_field():
    st = SchemaTools(FakeES(present=0, total=500))
    mcp = FakeMCP()
    st.register_tools(mcp)
    gfm = mcp.tools["get_field_mapping"]

    result = gfm("command_line", "process_create", schema_id="sysmon", index="winlogbeat-*")
    assert result["actual_field"] == "winlog.event_data.CommandLine"
    assert result.get("field_population", {}).get("populated") is False
    assert "warning" in result
    assert "FALSE-NEGATIVE" in result["warning"]
    assert "message" in result["recommended_fallback"]


def test_get_field_mapping_no_warning_when_populated():
    st = SchemaTools(FakeES(present=490, total=500))
    mcp = FakeMCP()
    st.register_tools(mcp)
    gfm = mcp.tools["get_field_mapping"]

    result = gfm("command_line", "process_create", schema_id="sysmon", index="winlogbeat-*")
    assert "warning" not in result
    assert result.get("field_population", {}).get("populated") is True


def test_detect_schema_warns_on_unpopulated_structured_fields():
    st = SchemaTools(FakeES(present=0, total=400))
    mcp = FakeMCP()
    st.register_tools(mcp)
    detect = mcp.tools["detect_schema_for_index"]

    result = detect("winlogbeat-*")
    assert result["detected"] is True
    assert result.get("structured_fields_populated") is False
    assert "warning" in result
