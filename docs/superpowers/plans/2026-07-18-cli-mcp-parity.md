# CrowdSentinel CLI–MCP Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand the standalone `crowdsentinel` CLI so it exposes every safe MCP capability, preserves all legacy commands, shares IoCs through persistent investigations, and cannot mutate Elasticsearch/OpenSearch evidence.

**Architecture:** Curated command paths and a generic safe-tool gateway will invoke the same in-process FastMCP tools used by the server. A group-scoped, non-eager CLI runtime will obtain MCP schemas and execute tools, while an immutable policy and exhaustive catalog prevent destructive calls and future interface drift.

**Tech Stack:** Python 3.10+, argparse, FastMCP 2.8, MCP 1.9, Pydantic 2.11, pytest/pytest-asyncio, Elasticsearch/OpenSearch clients, existing CrowdSentinel storage and connector modules.

**Approved design:** `docs/superpowers/specs/2026-07-18-cli-mcp-parity-design.md`

---

## Implementation Boundaries

### Files to create

- `src/cli/errors.py` - CLI-specific exceptions and exit codes.
- `src/cli/output.py` - shared JSON/table/summary output and stdout/stderr discipline.
- `src/cli/inputs.py` - JSON, `@file`, stdin, scalar, array, and object conversion.
- `src/cli/policy.py` - immutable destructive-operation blocklist and confirmations.
- `src/cli/catalog.py` - command specifications and exhaustive MCP-tool classification.
- `src/cli/runtime.py` - lazy group-scoped FastMCP discovery, invocation, resources, and prompts.
- `src/cli/parser.py` - grouped routing and schema-derived leaf argument parsers.
- `src/cli/commands/__init__.py` - combines command-spec collections.
- `src/cli/commands/system.py` - system, cluster, index, alias, and data-stream read paths.
- `src/cli/commands/search.py` - search, threat hunting, schema, and asset paths.
- `src/cli/commands/rules.py` - detection rule, ES|QL hunt, prompt, and analysis paths.
- `src/cli/commands/investigation.py` - investigation lifecycle and IoC paths.
- `src/cli/commands/forensics.py` - PCAP and Chainsaw paths.
- `src/cli/commands/endpoint.py` - Velociraptor, osquery, and correlation paths.
- `src/cli/commands/intel.py` - threat-intelligence paths and active-operation metadata.
- `src/cli/commands/guidance.py` - workflow tools plus resource/prompt routing.
- `src/cli/commands/tools.py` - generic `tool list/describe/call` handlers.
- `tests/cli/test_cli_policy.py` - immutable safety policy tests.
- `tests/cli/test_cli_inputs.py` - schema conversion tests.
- `tests/cli/test_cli_runtime.py` - FastMCP runtime and lazy initialization tests.
- `tests/cli/test_cli_grouped_parser.py` - grouped command/parser tests.
- `tests/cli/test_cli_investigations.py` - cross-process investigation/IoC tests.
- `tests/cli/test_cli_command_catalog.py` - command-to-tool routing tests.
- `tests/cli/test_cli_forensics.py` - PCAP/Chainsaw routing tests.
- `tests/cli/test_cli_endpoint.py` - optional endpoint routing tests.
- `tests/cli/test_cli_tool_gateway.py` - generic tools/resources/prompts tests.
- `tests/security/test_cli_read_only_policy.py` - end-to-end mutation denial tests.
- `tests/system/test_cli_mcp_parity.py` - live representative MCP/CLI equivalence tests.

### Files to modify

- `src/server.py` - support non-eager connection verification and selected tool groups without changing server defaults.
- `src/cli/main.py` - retain setup/auth/agent behavior, delegate tool-backed commands, and shrink to orchestration.
- `src/agent/mcp_bridge.py` - reuse one result-normalization helper instead of duplicating FastMCP result handling.
- `tests/cli/test_cli_commands.py` - retain all legacy subprocess contracts and add root/group help coverage.
- `tests/cli/test_cli_formatters.py` - import formatters from their new module.
- `tests/system/test_tool_registration.py` - verify default server registration remains unchanged.
- `README.md`, `HOW_TO_USE.md`, `QUICK_START.md`, `tests/README.md` - document the expanded CLI and validation tiers.

### Command naming rule

Keep the current flat `crowdsentinel hunt QUERY -i INDEX` command unchanged. Specialized hunt tools use `crowdsentinel threat ...`, not nested `hunt` actions, because query strings such as `ioc`, `timeframe`, or `lucene` are valid existing positional values and must not become reserved subcommands.

---

### Task 1: Freeze Legacy Behavior and Extract Output Formatting

**Files:**
- Create: `src/cli/output.py`
- Create: `tests/cli/test_cli_module_boundaries.py`
- Modify: `src/cli/main.py:1-438`
- Modify: `tests/cli/test_cli_formatters.py:6-9`
- Test: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Record the baseline before moving code**

Run:

```bash
git status --short
uv run python -m pytest tests/cli/test_cli_commands.py tests/cli/test_cli_formatters.py -q
```

Expected: clean except for the approved documentation work; all existing CLI tests pass.

- [ ] **Step 2: Write the failing module-boundary test**

Create `tests/cli/test_cli_module_boundaries.py`:

```python
import inspect

import pytest

from src.cli import main, output


def test_main_reexports_legacy_formatter_names() -> None:
    assert main._format_json is output.format_json
    assert main._format_table is output.format_table
    assert main._format_summary is output.format_summary
    assert main._emit is output.emit


def test_output_module_does_not_import_cli_main() -> None:
    assert "from src.cli.main" not in inspect.getsource(output)


def test_output_file_is_never_overwritten_implicitly(tmp_path) -> None:
    destination = tmp_path / "result.json"
    destination.write_text("analyst-owned\n")

    with pytest.raises(FileExistsError, match="already exists"):
        output.emit({"ok": True}, "json", output_file=str(destination))

    assert destination.read_text() == "analyst-owned\n"


def test_output_file_can_be_replaced_only_with_force(tmp_path) -> None:
    destination = tmp_path / "result.json"
    destination.write_text("old\n")

    output.emit(
        {"ok": True},
        "json",
        output_file=str(destination),
        force=True,
    )

    assert destination.read_text() == '{\n  "ok": true\n}\n'
```

- [ ] **Step 3: Run the boundary test and verify it fails**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_module_boundaries.py -q
```

Expected: FAIL because `src.cli.output` does not exist.

- [ ] **Step 4: Move formatters without changing their behavior**

Move the existing bodies of `_format_json`, `_format_table`, and `_format_summary` from `src/cli/main.py:20-401` into `src/cli/output.py`, changing only the leading underscore in each function name. Export the exact public surface below:

```python
__all__ = ["emit", "emit_error", "format_json", "format_summary", "format_table"]
```

This is a mechanical relocation: do not alter formatter output keys, headings, truncation, or newline behavior. Verify the move with `git diff --color-moved`. Then replace the old `_emit` body with the following implementation in `output.py`; it renders once, writes to stdout by default, and refuses to overwrite a file unless the analyst explicitly supplies `--force`:

```python
def emit(
    data: Any,
    output_mode: str,
    *,
    output_file: str | None = None,
    force: bool = False,
) -> None:
    formatters = {
        "json": format_json,
        "table": format_table,
        "summary": format_summary,
    }
    rendered = formatters.get(output_mode, format_json)(data) + "\n"
    if output_file is None:
        sys.stdout.write(rendered)
        return

    destination = Path(output_file).expanduser()
    if destination.exists() and not force:
        raise FileExistsError(f"Output file already exists: {destination}; rerun with --force to replace it")
    destination.write_text(rendered)


def emit_error(exc: Exception, output_mode: str) -> None:
    message = str(exc)
    sys.stderr.write(f"Error: {message}\n")
    if output_mode == "json":
        payload = {
            "error": {
                "type": type(exc).__name__,
                "message": message,
                "exit_code": getattr(exc, "exit_code", 1),
            }
        }
        sys.stdout.write(json.dumps(payload, indent=2, default=str) + "\n")
```

Preserve the existing `_emit` pre-format error-dictionary check immediately before the `formatters` assignment in this new function. Add `from pathlib import Path` to the relocated module.

Replace the removed section in `src/cli/main.py` with compatibility imports:

```python
from src.cli.output import (
    emit as _emit,
    emit_error as _emit_error,
    format_json as _format_json,
    format_summary as _format_summary,
    format_table as _format_table,
)
```

Update `tests/cli/test_cli_formatters.py`:

```python
from src.cli.output import format_json as _format_json
from src.cli.output import format_summary as _format_summary
from src.cli.output import format_table as _format_table
```

- [ ] **Step 5: Run formatter and subprocess regressions**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_module_boundaries.py tests/cli/test_cli_formatters.py tests/cli/test_cli_commands.py -q
```

Expected: PASS with byte-for-byte-compatible JSON/table/summary assertions and explicit no-overwrite behavior.

- [ ] **Step 6: Commit the extraction**

```bash
git add src/cli/output.py src/cli/main.py tests/cli/test_cli_module_boundaries.py tests/cli/test_cli_formatters.py
git commit -m "refactor(cli): extract shared output formatting"
```

---

### Task 2: Add Immutable CLI Errors and Safety Policy

**Files:**
- Create: `src/cli/errors.py`
- Create: `src/cli/policy.py`
- Create: `tests/cli/test_cli_policy.py`

- [ ] **Step 1: Write policy-denial tests first**

Create `tests/cli/test_cli_policy.py`:

```python
import pytest

from src.cli.errors import ConfirmationRequired, PolicyDenied
from src.cli.output import emit_error
from src.cli.policy import BLOCKED_TOOLS, require_cli_permission


EXPECTED_BLOCKED = {
    "create_index",
    "delete_index",
    "index_document",
    "delete_document",
    "delete_by_query",
    "create_data_stream",
    "delete_data_stream",
    "put_alias",
    "delete_alias",
    "general_api_request",
    "eql_delete",
    "cleanup_storage",
}


def test_destructive_tools_are_permanently_blocked(monkeypatch) -> None:
    monkeypatch.setenv("DISABLE_HIGH_RISK_OPERATIONS", "false")
    assert set(BLOCKED_TOOLS) == EXPECTED_BLOCKED
    for tool_name in EXPECTED_BLOCKED:
        with pytest.raises(PolicyDenied, match=tool_name):
            require_cli_permission(tool_name, {}, assume_yes=True)


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("velociraptor_collect_artifact", {"client_id": "C.123", "artifact": "Windows.System.Pslist"}),
        ("export_to_misp", {"push": True}),
    ],
)
def test_active_external_operations_require_confirmation(tool_name, arguments) -> None:
    with pytest.raises(ConfirmationRequired):
        require_cli_permission(tool_name, arguments, assume_yes=False)
    require_cli_permission(tool_name, arguments, assume_yes=True)


def test_misp_preview_does_not_require_confirmation() -> None:
    require_cli_permission("export_to_misp", {"push": False}, assume_yes=False)


def test_pcap_object_storage_requires_an_explicit_destination() -> None:
    with pytest.raises(PolicyDenied, match="output_directory"):
        require_cli_permission(
            "extract_objects",
            {"pcap_path": "capture.pcap", "store_files": True},
            assume_yes=True,
        )
    require_cli_permission(
        "extract_objects",
        {
            "pcap_path": "capture.pcap",
            "store_files": True,
            "output_directory": "./carved-objects",
        },
        assume_yes=True,
    )


def test_json_policy_error_is_machine_readable_and_actionable(capsys) -> None:
    exc = PolicyDenied("delete_index: indices must never be deleted from the CLI")
    emit_error(exc, "json")
    captured = capsys.readouterr()

    assert '"type": "PolicyDenied"' in captured.out
    assert '"exit_code": 4' in captured.out
    assert "delete_index" in captured.err
```

- [ ] **Step 2: Run the policy tests and verify they fail**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_policy.py -q
```

Expected: FAIL because the error and policy modules do not exist.

- [ ] **Step 3: Implement explicit CLI error types**

Create `src/cli/errors.py`:

```python
class CLIError(RuntimeError):
    exit_code = 1


class CapabilityUnavailable(CLIError):
    exit_code = 3


class PolicyDenied(CLIError):
    exit_code = 4


class ConfirmationRequired(CLIError):
    exit_code = 4


class ToolExecutionError(CLIError):
    exit_code = 1


class InputValidationError(CLIError):
    exit_code = 1
```

- [ ] **Step 4: Implement the immutable policy**

Create `src/cli/policy.py`:

```python
from collections.abc import Mapping
from typing import Any

from src.cli.errors import ConfirmationRequired, PolicyDenied


BLOCKED_TOOLS: dict[str, str] = {
    "create_index": "CLI access to Elasticsearch/OpenSearch is read-only",
    "delete_index": "indices must never be deleted from the CLI",
    "index_document": "source events must never be created or replaced from the CLI",
    "delete_document": "source events must never be deleted from the CLI",
    "delete_by_query": "source events must never be deleted from the CLI",
    "create_data_stream": "backend lifecycle operations are not exposed by the CLI",
    "delete_data_stream": "backend lifecycle operations are not exposed by the CLI",
    "put_alias": "alias mutation can redirect unrelated analyst queries",
    "delete_alias": "alias mutation can redirect unrelated analyst queries",
    "general_api_request": "an unrestricted API request could bypass CLI safety policy",
    "eql_delete": "the CLI cannot prove ownership of the async EQL search ID",
    "cleanup_storage": "stored investigations do not yet record reliable CLI creator provenance",
}

CONFIRMATION_TOOLS = {
    "velociraptor_collect_artifact": "start a remote endpoint collection",
}


def require_cli_permission(
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    assume_yes: bool,
) -> None:
    if tool_name in BLOCKED_TOOLS:
        raise PolicyDenied(f"{tool_name}: {BLOCKED_TOOLS[tool_name]}")

    if (
        tool_name == "extract_objects"
        and arguments.get("store_files") is True
        and not arguments.get("output_directory")
    ):
        raise PolicyDenied("extract_objects: store_files=true requires an explicit output_directory")

    action = CONFIRMATION_TOOLS.get(tool_name)
    if tool_name == "export_to_misp" and arguments.get("push") is True:
        action = "push a new event to the configured MISP server"

    if action and not assume_yes:
        raise ConfirmationRequired(f"{tool_name} would {action}; rerun with --yes or confirm interactively")
```

- [ ] **Step 5: Run policy tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_policy.py -q
```

Expected: PASS.

- [ ] **Step 6: Commit the safety boundary**

```bash
git add src/cli/errors.py src/cli/policy.py tests/cli/test_cli_policy.py
git commit -m "feat(cli): enforce immutable evidence safety policy"
```

---

### Task 3: Make MCP Server Construction Lazy and Tool-Group Aware

**Files:**
- Modify: `src/server.py:60-321`
- Modify: `src/cli/main.py:1157-1161`
- Create: `tests/cli/test_cli_server_profiles.py`
- Test: `tests/system/test_tool_registration.py`

- [ ] **Step 1: Write server-profile tests**

Create `tests/cli/test_cli_server_profiles.py`:

```python
import asyncio
from unittest.mock import MagicMock

import src.server as server_module
from src.server import SearchMCPServer


def _tool_names(server: SearchMCPServer) -> set[str]:
    loop = asyncio.new_event_loop()
    try:
        return set(loop.run_until_complete(server.mcp.get_tools()))
    finally:
        loop.close()


def test_cli_profile_skips_eager_ping_and_registers_only_requested_group(monkeypatch) -> None:
    client = MagicMock()
    client.config = {}
    monkeypatch.setattr(server_module, "create_search_client", lambda engine, verify_connection=True: client)

    server = SearchMCPServer(
        engine_type="elasticsearch",
        verify_connection=False,
        enabled_tool_groups={"investigation"},
    )

    names = _tool_names(server)
    assert "create_investigation" in names
    assert "get_shared_iocs" in names
    assert "get_cluster_health" not in names
    assert "smart_search" not in names


def test_default_profile_keeps_existing_registration(monkeypatch) -> None:
    client = MagicMock()
    client.config = {}
    monkeypatch.setattr(server_module, "create_search_client", lambda engine, verify_connection=True: client)

    server = SearchMCPServer(engine_type="elasticsearch")
    names = _tool_names(server)

    assert "get_cluster_health" in names
    assert "smart_search" in names
    assert "create_investigation" in names
    assert "pcap_overview" in names
```

- [ ] **Step 2: Run profile tests and verify the constructor fails**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_server_profiles.py -q
```

Expected: FAIL with unexpected `verify_connection` or `enabled_tool_groups` arguments.

- [ ] **Step 3: Add stable group names and constructor options**

Add near the imports in `src/server.py`:

```python
ALL_TOOL_GROUPS = frozenset(
    {
        "system",
        "core",
        "assets",
        "search",
        "analysis",
        "rules",
        "prompts",
        "chainsaw",
        "investigation",
        "pcap",
        "intel",
        "esql",
        "correlation",
        "velociraptor",
        "osquery",
        "guidance",
        "schema",
        "dfir",
    }
)
```

Change the constructor:

```python
class SearchMCPServer:
    def __init__(
        self,
        engine_type: str,
        *,
        verify_connection: bool = True,
        enabled_tool_groups: set[str] | frozenset[str] | None = None,
    ):
        self.engine_type = engine_type
        self.enabled_tool_groups = ALL_TOOL_GROUPS if enabled_tool_groups is None else frozenset(enabled_tool_groups)
        unknown = self.enabled_tool_groups - ALL_TOOL_GROUPS
        if unknown:
            raise ValueError(f"Unknown tool groups: {sorted(unknown)}")
        self.name = "crowdsentinel-mcp-server"
        self.mcp = FastMCP(self.name)
        apply_server_version(self.mcp, VERSION)
        configure_logging("crowdsentinel")
        self.logger = logging.getLogger("crowdsentinel.server")
        self.logger.info(f"Initialising {self.name}, Version: {VERSION}")
        self.search_client = create_search_client(
            self.engine_type,
            verify_connection=verify_connection,
        )
        self.rule_loader = self._initialize_rule_loader() if "rules" in self.enabled_tool_groups else None
        self.hunting_loader = None
        self.esql_client = None
        if self.engine_type == "elasticsearch" and "esql" in self.enabled_tool_groups:
            self._initialize_esql_components()
        self._register_tools()

    def _group_enabled(self, name: str) -> bool:
        return name in self.enabled_tool_groups
```

- [ ] **Step 4: Gate each registration block by its group**

Refactor `_register_tools` so the default profile behaves exactly as before, while selected profiles register only these classes:

```python
grouped_tool_classes = {
    "core": [IndexTools, DocumentTools, ClusterTools, AliasTools, DataStreamTools, GeneralTools],
    "assets": [AssetDiscoveryTools],
    "search": [EQLQueryTools, ThreatHuntingTools, SmartSearchTools],
    "analysis": [IoCAnalysisTools],
}
for group_name, tool_classes in grouped_tool_classes.items():
    if self._group_enabled(group_name):
        register.register_all_tools(tool_classes)
```

Wrap the remaining blocks with the exact group:

| Existing block | Group |
|---|---|
| `StatusTools` | `system` |
| `RuleManagementTools` | `rules` |
| `InvestigationPromptsTools` | `prompts` |
| `ChainsawHuntingTools` | `chainsaw` |
| `InvestigationStateTools` | `investigation` |
| `WiresharkTools` | `pcap` |
| `ThreatIntelTools` | `intel` |
| `ESQLHuntingTools` | `esql` |
| timeline-only `CrossCorrelationTools` | `correlation` |
| `VelociraptorTools` and VR correlation | `velociraptor` |
| `OsqueryTools` | `osquery` |
| `WorkflowGuidanceTools` | `guidance` |
| `SchemaTools` | `schema` |
| `DFIRResources` | `dfir` |

Do not change environment gates inside the Velociraptor or osquery blocks.

- [ ] **Step 5: Keep the agent and server defaults explicit**

The stdio/HTTP entry point remains:

```python
server = SearchMCPServer(engine_type=engine_type)
```

Change agent-mode construction in `src/cli/main.py` only to make its existing requirement explicit:

```python
cs_server = SearchMCPServer(engine_type="elasticsearch", verify_connection=True)
```

- [ ] **Step 6: Run profile and registration tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_server_profiles.py tests/security/test_server_version.py -q
uv run python -m pytest tests/system/test_tool_registration.py -q
```

Expected: hermetic tests PASS; system tests are skipped unless explicitly enabled.

- [ ] **Step 7: Commit lazy grouped registration**

```bash
git add src/server.py src/cli/main.py tests/cli/test_cli_server_profiles.py
git commit -m "refactor(server): support lazy CLI tool profiles"
```

---

### Task 4: Build the In-Process CLI Runtime and Schema Input Conversion

**Files:**
- Create: `src/cli/runtime.py`
- Create: `src/cli/inputs.py`
- Modify: `src/agent/mcp_bridge.py:216-239`
- Create: `tests/cli/test_cli_runtime.py`
- Create: `tests/cli/test_cli_inputs.py`

- [ ] **Step 1: Write input conversion tests**

Create `tests/cli/test_cli_inputs.py`:

```python
import io
import json

import pytest

from src.cli.errors import InputValidationError
from src.cli.inputs import coerce_value, parse_named_arguments, parse_tool_arguments


def test_coerce_scalars_arrays_objects_and_at_file(tmp_path) -> None:
    payload = tmp_path / "payload.json"
    payload.write_text(json.dumps([{"type": "ip", "value": "203.0.113.10"}]))

    assert coerce_value("7", {"type": "integer"}) == 7
    assert coerce_value("false", {"type": "boolean"}) is False
    assert coerce_value('["ip","domain"]', {"type": "array"}) == ["ip", "domain"]
    assert coerce_value(f"@{payload}", {"type": "array"})[0]["type"] == "ip"
    assert coerce_value('{"query":{"match_all":{}}}', {"type": "object"})["query"] == {"match_all": {}}


def test_dash_reads_structured_value_from_stdin(monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO('["198.51.100.10"]'))
    assert coerce_value("-", {"type": "array"}) == ["198.51.100.10"]


def test_parse_named_arguments_rejects_unknown_and_missing_required() -> None:
    schema = {
        "type": "object",
        "properties": {"index": {"type": "string"}, "limit": {"type": "integer"}},
        "required": ["index"],
    }
    with pytest.raises(InputValidationError, match="Unknown argument"):
        parse_named_arguments(["bogus=x"], schema)
    with pytest.raises(InputValidationError, match="Missing required"):
        parse_named_arguments(["limit=5"], schema)


def test_args_json_and_repeatable_pairs_merge_without_ambiguity(tmp_path) -> None:
    payload = tmp_path / "args.json"
    payload.write_text('{"index":"logs-*"}')
    schema = {
        "type": "object",
        "properties": {"index": {"type": "string"}, "limit": {"type": "integer"}},
        "required": ["index"],
    }

    assert parse_tool_arguments(["limit=5"], f"@{payload}", schema) == {
        "index": "logs-*",
        "limit": 5,
    }
    with pytest.raises(InputValidationError, match="provided more than once"):
        parse_tool_arguments(["index=other-*"], f"@{payload}", schema)
```

- [ ] **Step 2: Write lazy runtime tests**

Create `tests/cli/test_cli_runtime.py`:

```python
import asyncio
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from src.cli.errors import PolicyDenied, ToolExecutionError
from src.cli.runtime import CLIToolRuntime


class FakeServer:
    def __init__(self):
        self.mcp = FastMCP("fake")

        @self.mcp.tool()
        def add(left: int, right: int = 1) -> dict:
            return {"total": left + right}

        @self.mcp.tool()
        def explode() -> dict:
            raise RuntimeError("boom")

        @self.mcp.tool()
        async def slow() -> dict:
            await asyncio.sleep(0.1)
            return {"finished": True}


def test_runtime_is_lazy_and_normalizes_json() -> None:
    factory = MagicMock(return_value=FakeServer())
    runtime = CLIToolRuntime(server_factory=factory, groups={"core"})
    factory.assert_not_called()
    assert runtime.call("add", {"left": 2, "right": 3}) == {"total": 5}
    factory.assert_called_once()


def test_policy_runs_before_server_construction() -> None:
    factory = MagicMock(side_effect=AssertionError("must not construct server"))
    runtime = CLIToolRuntime(server_factory=factory, groups={"core"})
    with pytest.raises(PolicyDenied):
        runtime.call("delete_index", {"index": "logs-*"})
    factory.assert_not_called()


def test_runtime_translates_mcp_tool_failure() -> None:
    runtime = CLIToolRuntime(server_factory=lambda **kwargs: FakeServer(), groups={"core"})
    with pytest.raises(ToolExecutionError, match="boom"):
        runtime.call("explode", {})


def test_runtime_enforces_per_call_timeout() -> None:
    runtime = CLIToolRuntime(
        server_factory=lambda **kwargs: FakeServer(),
        groups={"core"},
        timeout=0.001,
    )
    with pytest.raises(ToolExecutionError, match="timed out"):
        runtime.call("slow", {})
```

- [ ] **Step 3: Run both test files and verify failure**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_inputs.py tests/cli/test_cli_runtime.py -q
```

Expected: FAIL because `inputs.py` and `runtime.py` do not exist.

- [ ] **Step 4: Implement schema conversion**

Create `src/cli/inputs.py` with:

```python
import json
import sys
from pathlib import Path
from typing import Any

from src.cli.errors import InputValidationError


def _schema_type(schema: dict[str, Any]) -> str | None:
    direct = schema.get("type")
    if isinstance(direct, str):
        return direct
    for branch in schema.get("anyOf", []):
        branch_type = branch.get("type")
        if branch_type != "null":
            return branch_type
    return None


def _load_raw(value: str) -> str:
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@"):
        path = Path(value[1:]).expanduser()
        if not path.is_file():
            raise InputValidationError(f"Argument file not found: {path}")
        return path.read_text()
    return value


def coerce_value(value: str, schema: dict[str, Any]) -> Any:
    raw = _load_raw(value)
    value_type = _schema_type(schema)
    try:
        if value_type == "integer":
            return int(raw)
        if value_type == "number":
            return float(raw)
        if value_type == "boolean":
            lowered = raw.lower()
            if lowered in {"true", "1", "yes"}:
                return True
            if lowered in {"false", "0", "no"}:
                return False
            raise ValueError("expected true or false")
        if value_type in {"array", "object"}:
            parsed = json.loads(raw)
            if value_type == "array" and not isinstance(parsed, list):
                raise ValueError("expected a JSON array")
            if value_type == "object" and not isinstance(parsed, dict):
                raise ValueError("expected a JSON object")
            return parsed
        return raw
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise InputValidationError(f"Invalid {value_type or 'value'}: {value}") from exc


def parse_named_arguments(
    pairs: list[str],
    input_schema: dict[str, Any],
    *,
    initial: dict[str, Any] | None = None,
) -> dict[str, Any]:
    properties = input_schema.get("properties", {})
    result = dict(initial or {})
    for pair in pairs:
        if "=" not in pair:
            raise InputValidationError(f"Expected NAME=VALUE, got: {pair}")
        name, raw = pair.split("=", 1)
        if name not in properties:
            raise InputValidationError(f"Unknown argument {name!r}; accepted: {', '.join(sorted(properties))}")
        if name in result:
            raise InputValidationError(f"Argument {name!r} was provided more than once")
        result[name] = coerce_value(raw, properties[name])
    missing = set(input_schema.get("required", [])) - result.keys()
    if missing:
        raise InputValidationError(f"Missing required arguments: {', '.join(sorted(missing))}")
    return result


def parse_tool_arguments(
    pairs: list[str],
    args_json: str | None,
    input_schema: dict[str, Any],
) -> dict[str, Any]:
    initial: dict[str, Any] = {}
    if args_json is not None:
        initial = coerce_value(args_json, {"type": "object"})
        unknown = set(initial) - set(input_schema.get("properties", {}))
        if unknown:
            raise InputValidationError(f"Unknown arguments: {', '.join(sorted(unknown))}")
    return parse_named_arguments(pairs, input_schema, initial=initial)
```

- [ ] **Step 5: Implement the runtime**

Create `src/cli/runtime.py`:

```python
import asyncio
import json
from collections.abc import Callable
from typing import Any

from src.cli.errors import CapabilityUnavailable, ToolExecutionError
from src.cli.policy import require_cli_permission


def run_sync(awaitable, *, timeout: float | None = None):
    loop = asyncio.new_event_loop()
    try:
        if timeout is not None:
            awaitable = asyncio.wait_for(awaitable, timeout=timeout)
        return loop.run_until_complete(awaitable)
    finally:
        loop.close()


def normalize_mcp_result(result: Any) -> Any:
    if isinstance(result, list):
        values = [
            item.text if hasattr(item, "text") else item.get("text", str(item)) if isinstance(item, dict) else str(item)
            for item in result
        ]
        raw = "\n".join(values)
    elif isinstance(result, str):
        raw = result
    else:
        return result

    if raw.startswith("Unexpected error in "):
        raise ToolExecutionError(raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


class CLIToolRuntime:
    def __init__(
        self,
        *,
        engine: str = "elasticsearch",
        groups: set[str] | frozenset[str],
        timeout: float = 300.0,
        server_factory: Callable[..., Any] | None = None,
    ):
        if server_factory is None:
            from src.server import SearchMCPServer

            server_factory = SearchMCPServer
        self.engine = engine
        self.groups = frozenset(groups)
        self.timeout = timeout
        self.server_factory = server_factory
        self._server = None
        self._tools = None

    def _ensure_loaded(self) -> None:
        if self._tools is not None:
            return
        self._server = self.server_factory(
            engine_type=self.engine,
            verify_connection=False,
            enabled_tool_groups=set(self.groups),
        )
        self._tools = run_sync(self._server.mcp.get_tools())

    def list_tools(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        return [
            {
                "name": name,
                "description": tool.to_mcp_tool().description or "",
                "inputSchema": tool.to_mcp_tool().inputSchema or {},
            }
            for name, tool in sorted(self._tools.items())
        ]

    def describe(self, tool_name: str) -> dict[str, Any]:
        for schema in self.list_tools():
            if schema["name"] == tool_name:
                return schema
        raise CapabilityUnavailable(f"Tool is not available in this environment: {tool_name}")

    def call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        assume_yes: bool = False,
    ) -> Any:
        require_cli_permission(tool_name, arguments, assume_yes=assume_yes)
        self._ensure_loaded()
        tool = self._tools.get(tool_name)
        if tool is None:
            raise CapabilityUnavailable(f"Tool is not available in this environment: {tool_name}")
        try:
            result = run_sync(tool.run(arguments), timeout=self.timeout)
        except asyncio.TimeoutError as exc:
            raise ToolExecutionError(f"{tool_name}: timed out after {self.timeout:g} seconds") from exc
        except Exception as exc:
            raise ToolExecutionError(f"{tool_name}: {exc}") from exc
        return normalize_mcp_result(result)

    def list_resources(self) -> list[dict[str, str]]:
        self._ensure_loaded()
        resources = run_sync(self._server.mcp.get_resources())
        return [
            {
                "uri": str(uri),
                "description": getattr(resource, "description", "") or "",
            }
            for uri, resource in sorted(resources.items(), key=lambda item: str(item[0]))
        ]

    def read_resource(self, uri: str) -> Any:
        self._ensure_loaded()
        resource = run_sync(self._server.mcp.get_resource(uri))
        return normalize_mcp_result(run_sync(resource.read()))
```

- [ ] **Step 6: Reuse normalization from the agent bridge**

Replace `MCPBridge._execute_crowdsentinel_tool` serialization logic with:

```python
from src.cli.runtime import normalize_mcp_result, run_sync


def _execute_crowdsentinel_tool(self, tool_obj: Any, arguments: dict[str, Any]) -> str:
    result = normalize_mcp_result(run_sync(tool_obj.run(arguments)))
    return result if isinstance(result, str) else json.dumps(result, default=str)
```

This keeps external-process JSON-RPC code unchanged.

- [ ] **Step 7: Run focused and agent regressions**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_inputs.py tests/cli/test_cli_runtime.py tests/agent/test_mcp_bridge_resources.py tests/cli/test_cli_agent.py -q
```

Expected: PASS.

- [ ] **Step 8: Commit runtime infrastructure**

```bash
git add src/cli/runtime.py src/cli/inputs.py src/agent/mcp_bridge.py tests/cli/test_cli_runtime.py tests/cli/test_cli_inputs.py
git commit -m "feat(cli): invoke MCP tools through a lazy runtime"
```

---

### Task 5: Add Command Specifications and Schema-Derived Leaf Parsing

**Files:**
- Create: `src/cli/catalog.py`
- Create: `src/cli/parser.py`
- Create: `src/cli/commands/__init__.py`
- Create: `tests/cli/test_cli_grouped_parser.py`
- Modify: `src/cli/main.py:1210-1630`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Write parser behavior tests**

Create `tests/cli/test_cli_grouped_parser.py`:

```python
from unittest.mock import MagicMock

import pytest

from src.cli.catalog import CommandSpec, CommandRegistry
from src.cli.parser import parse_grouped_command


SCHEMA = {
    "name": "create_investigation",
    "description": "Create an investigation",
    "inputSchema": {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "severity": {"type": "string", "default": "medium"},
            "tags": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]},
        },
        "required": ["name"],
    },
}


def test_schema_parser_uses_positionals_and_typed_options() -> None:
    spec = CommandSpec(
        path=("investigation", "create"),
        tool="create_investigation",
        groups=frozenset({"investigation"}),
        positionals=("name",),
    )
    runtime = MagicMock()
    runtime.describe.return_value = SCHEMA
    runtime_factory = MagicMock(return_value=runtime)

    parsed = parse_grouped_command(
        [
            "investigation",
            "create",
            "Case 42",
            "--severity",
            "high",
            "--tags",
            '["apt","c2"]',
            "--engine",
            "opensearch",
            "--timeout",
            "12",
        ],
        CommandRegistry([spec]),
        runtime_factory=runtime_factory,
    )

    assert parsed.spec is spec
    assert parsed.runtime is runtime
    assert parsed.arguments == {"name": "Case 42", "severity": "high", "tags": ["apt", "c2"]}
    runtime_factory.assert_called_once_with(
        engine="opensearch",
        groups={"investigation"},
        timeout=12.0,
    )


def test_old_hunt_query_named_ioc_is_not_claimed_as_grouped_command() -> None:
    registry = CommandRegistry([])
    assert registry.resolve(["hunt", "ioc", "-i", "logs-*"]) is None


def test_group_help_does_not_require_a_search_connection(capsys) -> None:
    registry = CommandRegistry(
        [
            CommandSpec(
                path=("investigation", "create"),
                tool="create_investigation",
                groups=frozenset({"investigation"}),
            )
        ]
    )
    with pytest.raises(SystemExit) as exc:
        parse_grouped_command(
            ["investigation", "--help"],
            registry,
            runtime_factory=MagicMock(side_effect=AssertionError("must stay lazy")),
        )
    assert exc.value.code == 0
    assert "create" in capsys.readouterr().out
```

- [ ] **Step 2: Run parser tests and verify failure**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_grouped_parser.py -q
```

Expected: FAIL because the catalog and grouped parser do not exist.

- [ ] **Step 3: Implement command specifications and longest-path resolution**

Create `src/cli/catalog.py`:

```python
from dataclasses import dataclass, field
from typing import Any, Iterable


@dataclass(frozen=True)
class CommandSpec:
    path: tuple[str, ...]
    tool: str
    groups: frozenset[str]
    positionals: tuple[str, ...] = ()
    fixed_args: tuple[tuple[str, Any], ...] = ()
    description: str = ""
    availability: str | None = None
    no_findings_exit: bool = False

    @property
    def fixed(self) -> dict[str, Any]:
        return dict(self.fixed_args)


class CommandRegistry:
    def __init__(self, specs: Iterable[CommandSpec]):
        self.specs = tuple(specs)
        paths = [spec.path for spec in self.specs]
        if len(paths) != len(set(paths)):
            raise ValueError("Duplicate CLI command path")

    def resolve(self, argv: list[str]) -> CommandSpec | None:
        matches = [spec for spec in self.specs if tuple(argv[: len(spec.path)]) == spec.path]
        return max(matches, key=lambda spec: len(spec.path), default=None)

    def groups(self) -> dict[str, list[CommandSpec]]:
        result: dict[str, list[CommandSpec]] = {}
        for spec in self.specs:
            result.setdefault(spec.path[0], []).append(spec)
        return result

    @property
    def tool_names(self) -> set[str]:
        return {spec.tool for spec in self.specs}
```

- [ ] **Step 4: Implement schema-derived leaf parsing**

Create `src/cli/parser.py`. The key public shape must be:

```python
import argparse
from dataclasses import dataclass
from typing import Any, Callable

from src.cli.catalog import CommandRegistry, CommandSpec
from src.cli.inputs import coerce_value
from src.cli.runtime import CLIToolRuntime


@dataclass
class ParsedCommand:
    spec: CommandSpec
    runtime: CLIToolRuntime
    arguments: dict[str, Any]
    output: str
    output_file: str | None
    force: bool
    investigation: str | None
    assume_yes: bool


def _property_type(raw: str, schema: dict[str, Any]):
    return coerce_value(raw, schema)


def _leaf_parser(
    spec: CommandSpec,
    tool_schema: dict[str, Any],
    *,
    default_engine: str,
    default_timeout: float,
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crowdsentinel " + " ".join(spec.path),
        description=tool_schema.get("description") or spec.description,
    )
    parser.add_argument("-o", "--output", choices=["json", "table", "summary"], default="json")
    parser.add_argument("--output-file")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--investigation")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument(
        "--engine",
        choices=["elasticsearch", "opensearch"],
        default=default_engine,
    )
    parser.add_argument("--timeout", type=float, default=default_timeout)

    input_schema = tool_schema.get("inputSchema", {})
    properties = input_schema.get("properties", {})
    required = set(input_schema.get("required", []))
    control_names = {
        "output",
        "output_file",
        "force",
        "investigation",
        "yes",
        "engine",
        "timeout",
    }

    for name in spec.positionals:
        parser.add_argument(name, type=lambda raw, s=properties[name]: _property_type(raw, s))

    for name, property_schema in properties.items():
        if name in spec.positionals or name in spec.fixed or name in control_names:
            continue
        option = "--" + name.replace("_", "-").lower()
        kwargs: dict[str, Any] = {
            "dest": name,
            "type": lambda raw, s=property_schema: _property_type(raw, s),
        }
        if "default" in property_schema:
            kwargs["default"] = property_schema["default"]
        elif name in required:
            kwargs["required"] = True
        else:
            kwargs["default"] = None
        parser.add_argument(option, **kwargs)
    return parser


def _print_group_help(group: str, registry: CommandRegistry) -> None:
    print(f"Usage: crowdsentinel {group} COMMAND [OPTIONS]\\n")
    print("Commands:")
    for spec in sorted(registry.groups()[group], key=lambda item: item.path):
        suffix = " ".join(spec.path[1:])
        print(f"  {suffix:24} {spec.description}")


def parse_grouped_command(
    argv: list[str],
    registry: CommandRegistry,
    *,
    engine: str = "elasticsearch",
    timeout: float = 300.0,
    runtime_factory: Callable[..., CLIToolRuntime] = CLIToolRuntime,
) -> ParsedCommand | None:
    if argv and argv[0] in registry.groups() and (len(argv) == 1 or argv[1] in {"-h", "--help"}):
        _print_group_help(argv[0], registry)
        raise SystemExit(0)

    spec = registry.resolve(argv)
    if spec is None:
        return None
    leaf_argv = argv[len(spec.path) :]
    bootstrap = argparse.ArgumentParser(add_help=False)
    bootstrap.add_argument(
        "--engine",
        choices=["elasticsearch", "opensearch"],
        default=engine,
    )
    bootstrap.add_argument("--timeout", type=float, default=timeout)
    runtime_options, _unknown = bootstrap.parse_known_args(leaf_argv)
    runtime = runtime_factory(
        engine=runtime_options.engine,
        groups=set(spec.groups) | {"investigation"},
        timeout=runtime_options.timeout,
    )
    schema = runtime.describe(spec.tool)
    namespace = _leaf_parser(
        spec,
        schema,
        default_engine=runtime_options.engine,
        default_timeout=runtime_options.timeout,
    ).parse_args(leaf_argv)
    values = vars(namespace)
    control = {
        key: values.pop(key)
        for key in (
            "output",
            "output_file",
            "force",
            "investigation",
            "yes",
            "engine",
            "timeout",
        )
    }
    arguments = spec.fixed | {key: value for key, value in values.items() if value is not None}
    tool_properties = schema.get("inputSchema", {}).get("properties", {})
    if "force" in tool_properties and control["force"]:
        arguments["force"] = True
    return ParsedCommand(
        spec=spec,
        runtime=runtime,
        arguments=arguments,
        output=control["output"],
        output_file=control["output_file"],
        force=control["force"],
        investigation=control["investigation"],
        assume_yes=control["yes"],
    )
```

The implementation must preserve the original MCP property name in `dest`. This is required for Velociraptor's existing capitalized `Fields` and `IdRegex` arguments even though their flags become `--fields` and `--idregex`.

The parser returns the same runtime it used for schema discovery, avoiding a second server construction during dispatch. Registering the lightweight `investigation` group alongside each command lets the global `--investigation ID` selector resume state in that same FastMCP instance; it does not create or activate an investigation implicitly.

- [ ] **Step 5: Add grouped dispatch without breaking the legacy parser**

Add to `src/cli/main.py`:

```python
def _dispatch_grouped(argv: list[str]) -> int | None:
    from src.cli.commands import COMMAND_REGISTRY
    from src.cli.parser import parse_grouped_command

    parsed = parse_grouped_command(argv, COMMAND_REGISTRY)
    if parsed is None:
        return None

    runtime = parsed.runtime
    if parsed.investigation:
        runtime.call(
            "resume_investigation",
            {"investigation_id": parsed.investigation},
            assume_yes=True,
        )
    result = runtime.call(
        parsed.spec.tool,
        parsed.arguments,
        assume_yes=parsed.assume_yes,
    )
    _emit(
        result,
        parsed.output,
        output_file=parsed.output_file,
        force=parsed.force,
    )
    if parsed.spec.no_findings_exit:
        total = result.get("total_hits", result.get("total", 0)) if isinstance(result, dict) else 0
        return 0 if total else 2
    return 0
```

Change `main` to accept an optional argument vector and try grouped routing first:

```python
def _requested_output(argv: list[str]) -> str:
    for index, token in enumerate(argv):
        if token in {"-o", "--output"} and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith("--output="):
            return token.split("=", 1)[1]
    return "json"


def main(argv: list[str] | None = None):
    signal.signal(signal.SIGINT, lambda _sig, _frame: sys.exit(130))
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        grouped_exit = _dispatch_grouped(argv)
        if grouped_exit is not None:
            sys.exit(grouped_exit)
        parser = _build_parser()
        args = parser.parse_args(argv)
        if not args.command:
            parser.print_help()
            sys.exit(0)
        sys.exit(args.func(args))
    except KeyboardInterrupt:
        sys.exit(130)
    except CLIError as exc:
        _emit_error(exc, _requested_output(argv))
        sys.exit(exc.exit_code)
    except Exception as exc:
        _handle_cli_error(exc)
```

Import `CLIError` at module level. At this point `COMMAND_REGISTRY` may be empty; feature tasks populate it.

- [ ] **Step 6: Add the command package aggregator**

Create `src/cli/commands/__init__.py`:

```python
from src.cli.catalog import CommandRegistry

COMMAND_SPECS = ()
COMMAND_REGISTRY = CommandRegistry(COMMAND_SPECS)
```

- [ ] **Step 7: Run parser and legacy tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_grouped_parser.py tests/cli/test_cli_commands.py -q
```

Expected: PASS, including the old `hunt ioc -i logs-*` routing assertion.

- [ ] **Step 8: Commit the routing framework**

```bash
git add src/cli/catalog.py src/cli/parser.py src/cli/commands/__init__.py src/cli/main.py tests/cli/test_cli_grouped_parser.py tests/cli/test_cli_commands.py
git commit -m "feat(cli): add schema-driven grouped command routing"
```

---

### Task 6: Add Persistent Investigation and Cross-Process IoC Commands

**Files:**
- Create: `src/cli/commands/investigation.py`
- Modify: `src/cli/commands/__init__.py`
- Create: `tests/cli/test_cli_investigations.py`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Write cross-process state tests**

Create `tests/cli/test_cli_investigations.py`:

```python
import json
import os
import subprocess
import sys


def run_cli(storage_path, *args):
    script = f"import sys; sys.argv = ['crowdsentinel'] + {list(args)!r}; from src.cli.main import main; main()"
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "CROWDSENTINEL_STORAGE_PATH": str(storage_path)},
        timeout=30,
    )


def test_investigation_iocs_survive_separate_cli_processes(tmp_path) -> None:
    created = run_cli(
        tmp_path,
        "investigation",
        "create",
        "CLI Case",
        "--severity",
        "high",
        "-o",
        "json",
    )
    assert created.returncode == 0, created.stderr
    investigation_id = json.loads(created.stdout)["id"]

    added = run_cli(
        tmp_path,
        "investigation",
        "add-iocs",
        "--iocs",
        '[{"type":"ip","value":"203.0.113.10","tags":["c2"]}]',
        "-o",
        "json",
    )
    assert added.returncode == 0, added.stderr

    shared = run_cli(tmp_path, "investigation", "iocs", "-o", "json")
    assert shared.returncode == 0, shared.stderr
    payload = json.loads(shared.stdout)
    assert payload["iocs"][0]["value"] == "203.0.113.10"
    assert payload["iocs"][0]["sources"] == ["manual_add"]

    resumed = run_cli(
        tmp_path,
        "investigation",
        "summary",
        "--investigation",
        investigation_id,
        "--format",
        "json",
        "-o",
        "json",
    )
    assert resumed.returncode == 0, resumed.stderr
    assert json.loads(resumed.stdout)["statistics"]["total_iocs"] == 1
```

- [ ] **Step 2: Run the first state test and verify failure**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_investigations.py::test_investigation_iocs_survive_separate_cli_processes -q
```

Expected: FAIL because the investigation command paths are not registered.

- [ ] **Step 3: Add all safe investigation tool specifications**

Create `src/cli/commands/investigation.py`:

```python
from src.cli.catalog import CommandSpec


INVESTIGATION_SPECS = (
    CommandSpec(
        ("investigation", "list"),
        "list_investigations",
        frozenset({"investigation"}),
        description="List stored investigations",
    ),
    CommandSpec(
        ("investigation", "create"),
        "create_investigation",
        frozenset({"investigation"}),
        positionals=("name",),
        description="Create and activate an investigation",
    ),
    CommandSpec(
        ("investigation", "resume"),
        "resume_investigation",
        frozenset({"investigation"}),
        positionals=("investigation_id",),
        description="Resume an investigation",
    ),
    CommandSpec(
        ("investigation", "current"),
        "get_investigation_summary",
        frozenset({"investigation"}),
        fixed_args=(("format", "compact"),),
        description="Show the active investigation",
    ),
    CommandSpec(
        ("investigation", "summary"),
        "get_investigation_summary",
        frozenset({"investigation"}),
        description="Show investigation details",
    ),
    CommandSpec(
        ("investigation", "add-iocs"),
        "add_iocs_to_investigation",
        frozenset({"investigation"}),
        description="Add manual IoCs",
    ),
    CommandSpec(
        ("investigation", "iocs"),
        "get_shared_iocs",
        frozenset({"investigation"}),
        description="Read shared cross-tool IoCs",
    ),
    CommandSpec(
        ("investigation", "export"),
        "export_iocs",
        frozenset({"investigation"}),
        description="Export investigation IoCs",
    ),
    CommandSpec(
        ("investigation", "close"),
        "close_investigation",
        frozenset({"investigation"}),
        description="Close without deleting an investigation",
    ),
    CommandSpec(
        ("investigation", "context"),
        "get_progressive_disclosure",
        frozenset({"investigation"}),
        description="Show recent investigation context",
    ),
)
```

Deliberately omit `cleanup_storage`.

Update `src/cli/commands/__init__.py`:

```python
from src.cli.catalog import CommandRegistry
from src.cli.commands.investigation import INVESTIGATION_SPECS

COMMAND_SPECS = INVESTIGATION_SPECS
COMMAND_REGISTRY = CommandRegistry(COMMAND_SPECS)
```

- [ ] **Step 4: Run state and storage regressions**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_investigations.py -q
uv run python -m pytest tests/storage tests/test_cross_tool_ioc_sharing.py tests/test_grouped_ioc_capture.py -q
```

Expected: state test PASS; storage and auto-capture tests PASS.

- [ ] **Step 5: Add a same-runtime auto-capture assertion**

Add to `tests/cli/test_cli_investigations.py`:

```python
def test_existing_auto_capture_is_visible_to_cli_across_processes(tmp_path) -> None:
    capture_script = """
from src.storage import auto_capture
from src.storage.config import StorageConfig, set_config
from pathlib import Path

set_config(StorageConfig(base_path=Path(r'__STORAGE_PATH__')))
auto_capture._client = None
client = auto_capture.get_client()
client.create_investigation('Auto Capture')
auto_capture.auto_capture_elasticsearch_results(
    {
        'hits': {
            'hits': [
                {
                    '_source': {
                        '@timestamp': '2026-07-18T12:00:00Z',
                        'source': {'ip': '198.51.100.20'},
                        'message': 'connection to 198.51.100.20',
                    }
                }
            ]
        }
    },
    'smart_search',
    query_description='CLI auto-capture test',
)
""".replace("__STORAGE_PATH__", str(tmp_path))
    captured = subprocess.run(
        [sys.executable, "-c", capture_script],
        capture_output=True,
        text=True,
        env={**os.environ, "CROWDSENTINEL_STORAGE_PATH": str(tmp_path)},
        timeout=30,
    )
    assert captured.returncode == 0, captured.stderr

    result = run_cli(tmp_path, "investigation", "iocs", "-o", "json")
    assert result.returncode == 0, result.stderr
    values = {item["value"] for item in json.loads(result.stdout)["iocs"]}
    assert "198.51.100.20" in values
```

- [ ] **Step 6: Run the complete investigation test**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_investigations.py tests/storage -q
```

Expected: PASS.

- [ ] **Step 7: Commit investigation parity**

```bash
git add src/cli/commands/investigation.py src/cli/commands/__init__.py tests/cli/test_cli_investigations.py
git commit -m "feat(cli): persist investigations and share IoCs"
```

---

### Task 7: Add Read-Only System, Search, Threat, Schema, and Asset Commands

**Files:**
- Create: `src/cli/commands/system.py`
- Create: `src/cli/commands/search.py`
- Modify: `src/cli/commands/__init__.py`
- Modify: `src/cli/main.py:511-714`
- Create: `tests/cli/test_cli_command_catalog.py`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Write command-to-tool routing tests**

Create `tests/cli/test_cli_command_catalog.py`:

```python
import pytest

from src.cli.commands import COMMAND_REGISTRY


@pytest.mark.parametrize(
    ("path", "tool"),
    [
        (("system", "status"), "get_system_status"),
        (("cluster", "health"), "get_cluster_health"),
        (("index", "list"), "list_indices"),
        (("alias", "show"), "get_alias"),
        (("data-stream", "list"), "get_data_stream"),
        (("search", "smart"), "smart_search"),
        (("search", "eql"), "eql_search"),
        (("search", "esql"), "esql_query"),
        (("threat", "ioc"), "hunt_for_ioc"),
        (("threat", "kill-chain"), "hunt_by_kill_chain_stage"),
        (("schema", "detect"), "detect_schema_for_index"),
        (("assets", "discover"), "discover_all_assets"),
    ],
)
def test_curated_path_maps_to_expected_mcp_tool(path, tool) -> None:
    spec = COMMAND_REGISTRY.resolve(list(path))
    assert spec is not None
    assert spec.tool == tool
```

- [ ] **Step 2: Run routing tests and verify missing paths**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_command_catalog.py -q
```

Expected: FAIL for system/search/schema/asset paths.

- [ ] **Step 3: Add read-only system specifications**

Create `src/cli/commands/system.py`:

```python
from src.cli.catalog import CommandSpec


SYSTEM_SPECS = (
    CommandSpec(
        ("system", "status"), "get_system_status", frozenset({"system"}), description="Show connector readiness"
    ),
    CommandSpec(
        ("system", "capabilities"),
        "list_available_capabilities",
        frozenset({"system"}),
        description="List available capabilities",
    ),
    CommandSpec(("cluster", "health"), "get_cluster_health", frozenset({"core"}), description="Show cluster health"),
    CommandSpec(("cluster", "stats"), "get_cluster_stats", frozenset({"core"}), description="Show cluster statistics"),
    CommandSpec(("index", "list"), "list_indices", frozenset({"core"}), description="List indices"),
    CommandSpec(
        ("index", "show"), "get_index", frozenset({"core"}), positionals=("index",), description="Show index metadata"
    ),
    CommandSpec(("alias", "list"), "list_aliases", frozenset({"core"}), description="List aliases"),
    CommandSpec(
        ("alias", "show"),
        "get_alias",
        frozenset({"core"}),
        positionals=("index",),
        description="Show aliases for an index",
    ),
    CommandSpec(
        ("data-stream", "list"),
        "get_data_stream",
        frozenset({"core"}),
        fixed_args=(("name", None),),
        description="List data streams",
    ),
    CommandSpec(
        ("data-stream", "show"),
        "get_data_stream",
        frozenset({"core"}),
        positionals=("name",),
        description="Show a data stream",
    ),
)
```

No create, delete, document-index, or alias-write specification is permitted.

- [ ] **Step 4: Add search, threat, schema, and asset specifications**

Create `src/cli/commands/search.py`:

```python
from src.cli.catalog import CommandSpec


SEARCH_SPECS = (
    CommandSpec(
        ("search", "documents"),
        "search_documents",
        frozenset({"core"}),
        positionals=("index",),
        description="Run a read-only Query DSL search",
    ),
    CommandSpec(
        ("search", "document"),
        "get_document",
        frozenset({"core"}),
        positionals=("index", "id"),
        description="Read one document",
    ),
    CommandSpec(
        ("search", "smart"),
        "smart_search",
        frozenset({"search"}),
        positionals=("query",),
        description="Run token-efficient smart search",
    ),
    CommandSpec(
        ("search", "threat"),
        "threat_hunt_search",
        frozenset({"search"}),
        positionals=("query",),
        description="Run an IoC-extracting threat search",
    ),
    CommandSpec(
        ("search", "count"), "quick_count", frozenset({"search"}), description="Count and group matching events"
    ),
    CommandSpec(
        ("search", "eql"), "eql_search", frozenset({"search"}), positionals=("query",), description="Run an EQL query"
    ),
    CommandSpec(
        ("search", "eql-status"),
        "eql_get_status",
        frozenset({"search"}),
        positionals=("eql_search_id",),
        description="Read asynchronous EQL status",
    ),
    CommandSpec(
        ("search", "esql"), "esql_query", frozenset({"esql"}), positionals=("query",), description="Run an ES|QL query"
    ),
)

THREAT_SPECS = (
    CommandSpec(
        ("threat", "timeframe"),
        "hunt_by_timeframe",
        frozenset({"search"}),
        positionals=("index",),
        description="Hunt selected behaviors in a time range",
    ),
    CommandSpec(
        ("threat", "failed-logins"),
        "analyze_failed_logins",
        frozenset({"search"}),
        positionals=("index",),
        description="Analyze failed authentication",
    ),
    CommandSpec(
        ("threat", "process"),
        "analyze_process_creation",
        frozenset({"search"}),
        positionals=("index",),
        description="Analyze process creation",
    ),
    CommandSpec(
        ("threat", "ioc"), "hunt_for_ioc", frozenset({"search"}), positionals=("ioc",), description="Hunt an IoC"
    ),
    CommandSpec(
        ("threat", "host"),
        "get_host_activity_timeline",
        frozenset({"search"}),
        positionals=("hostname",),
        description="Build a host activity timeline",
    ),
    CommandSpec(
        ("threat", "lucene"),
        "search_with_lucene",
        frozenset({"search"}),
        positionals=("lucene_query",),
        description="Run a Lucene threat query",
    ),
    CommandSpec(
        ("threat", "kill-chain"),
        "hunt_by_kill_chain_stage",
        frozenset({"search"}),
        positionals=("stage",),
        description="Hunt a Cyber Kill Chain stage",
    ),
    CommandSpec(
        ("threat", "adjacent"),
        "hunt_adjacent_stages",
        frozenset({"search"}),
        description="Hunt stages adjacent to known activity",
    ),
)

SCHEMA_SPECS = (
    CommandSpec(("schema", "list"), "list_available_schemas", frozenset({"schema"}), description="List log schemas"),
    CommandSpec(
        ("schema", "show"),
        "get_schema_details",
        frozenset({"schema"}),
        positionals=("schema_id",),
        description="Show a log schema",
    ),
    CommandSpec(
        ("schema", "map"),
        "get_field_mapping",
        frozenset({"schema"}),
        positionals=("semantic_field", "event_type"),
        description="Resolve a canonical field",
    ),
    CommandSpec(
        ("schema", "detect"),
        "detect_schema_for_index",
        frozenset({"schema"}),
        positionals=("index_pattern",),
        description="Detect index schema",
    ),
    CommandSpec(
        ("schema", "event-fields"),
        "get_event_type_fields",
        frozenset({"schema"}),
        positionals=("event_type",),
        description="List event-type fields",
    ),
)

ASSET_SPECS = (
    CommandSpec(
        ("assets", "discover"), "discover_all_assets", frozenset({"assets"}), description="Discover indexed assets"
    ),
    CommandSpec(("assets", "saved"), "get_saved_assets", frozenset({"assets"}), description="Show saved assets"),
    CommandSpec(
        ("assets", "by-type"),
        "get_indices_by_type",
        frozenset({"assets"}),
        positionals=("log_type",),
        description="Find indices by telemetry type",
    ),
    CommandSpec(
        ("assets", "metadata"),
        "get_index_metadata",
        frozenset({"assets"}),
        positionals=("index_pattern",),
        description="Read index metadata",
    ),
)
```

- [ ] **Step 5: Aggregate the new specifications**

Set `COMMAND_SPECS` in `src/cli/commands/__init__.py` to:

```python
COMMAND_SPECS = INVESTIGATION_SPECS + SYSTEM_SPECS + SEARCH_SPECS + THREAT_SPECS + SCHEMA_SPECS + ASSET_SPECS
```

- [ ] **Step 6: Redirect legacy handlers to the shared runtime**

Add one helper to `src/cli/main.py`:

```python
def _call_cli_tool(tool_name: str, arguments: dict, groups: set[str]):
    from src.cli.runtime import CLIToolRuntime

    return CLIToolRuntime(groups=groups).call(tool_name, arguments)
```

Replace direct implementations for these handlers:

| Legacy handler | Tool | Argument mapping |
|---|---|---|
| `_cmd_health` | `get_cluster_health` | `{}` |
| `_cmd_indices` | `list_indices` | `{}` |
| `_cmd_hunt` | `threat_hunt_search` | `index, query, timeframe_minutes, max_sample_events, analysis_size, extract_iocs=True, map_mitre=True` |
| `_cmd_eql` | `eql_search` | `index, query, size` |
| `_cmd_esql` | `esql_query` | `query, auto_discover, lean` |
| `_cmd_schema` | `detect_schema_for_index` | `index_pattern=args.index` |
| `_cmd_ioc` | `hunt_for_ioc` | `index, ioc=args.value, ioc_type=args.type, timeframe_minutes` |

Keep the existing `0/2` no-findings exit behavior in `_cmd_hunt` and `_cmd_ioc`.

- [ ] **Step 7: Run routing, legacy, and query regressions**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_command_catalog.py tests/cli/test_cli_commands.py tests/test_query_sanitizer.py tests/test_hunt_for_ioc_ip.py -q
```

Expected: PASS.

- [ ] **Step 8: Commit read-only search parity**

```bash
git add src/cli/commands/system.py src/cli/commands/search.py src/cli/commands/__init__.py src/cli/main.py tests/cli/test_cli_command_catalog.py tests/cli/test_cli_commands.py
git commit -m "feat(cli): add read-only search and discovery commands"
```

---

### Task 8: Add Detection Rules, Analysis, ES|QL Hunts, and Guided Prompts

**Files:**
- Create: `src/cli/commands/rules.py`
- Modify: `src/cli/commands/__init__.py`
- Modify: `src/cli/main.py:579-699,1078-1103`
- Modify: `tests/cli/test_cli_command_catalog.py`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Add failing coverage for every tool in these families**

Append to the parameterization in `tests/cli/test_cli_command_catalog.py`:

```python
((("rules", "list"), "list_detection_rules"),)
((("rules", "show"), "get_rule_details"),)
((("rules", "run"), "execute_detection_rule"),)
((("rules", "run-many"), "execute_multiple_rules"),)
((("rules", "mitre"), "search_rules_by_mitre_attack"),)
((("rules", "stats"), "get_rule_statistics"),)
((("rules", "category"), "hunt_with_rule_category"),)
((("rules", "validate"), "validate_rule_for_data"),)
((("rules", "suggest"), "suggest_rules_for_data"),)
((("analysis", "results"), "analyze_search_results"),)
((("analysis", "report"), "generate_investigation_report"),)
((("analysis", "kill-chain"), "analyze_kill_chain_stage"),)
((("analysis", "kill-chain-overview"), "get_kill_chain_overview"),)
((("analysis", "map-kill-chain"), "map_events_to_kill_chain"),)
((("esql-hunt", "list"), "list_esql_hunts"),)
((("esql-hunt", "show"), "get_esql_hunt_details"),)
((("esql-hunt", "run"), "execute_esql_hunt"),)
((("esql-hunt", "indices"), "discover_esql_indices"),)
((("esql-hunt", "history"), "get_esql_execution_history"),)
((("esql-hunt", "support"), "check_esql_support"),)
((("esql-hunt", "process"), "hunt_suspicious_process_activity"),)
((("prompt", "list"), "show_investigation_prompts"),)
((("prompt", "start"), "start_guided_investigation"),)
((("prompt", "run"), "investigate_with_prompt"),)
((("prompt", "query"), "get_investigation_query"),)
((("prompt", "triage"), "quick_triage"),)
```

Also assert `execute_esql_hunt` and `esql_query` are absent when `engine="opensearch"` reports them unavailable.

- [ ] **Step 2: Run the expanded catalog test**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_command_catalog.py -q
```

Expected: FAIL for the new command paths.

- [ ] **Step 3: Create all rule, analysis, ES|QL, and prompt specifications**

Create `src/cli/commands/rules.py`:

```python
from src.cli.catalog import CommandSpec


RULE_SPECS = (
    CommandSpec(("rules", "list"), "list_detection_rules", frozenset({"rules"}), description="List detection rules"),
    CommandSpec(
        ("rules", "show"),
        "get_rule_details",
        frozenset({"rules"}),
        positionals=("rule_id",),
        description="Show rule details",
    ),
    CommandSpec(
        ("rules", "run"),
        "execute_detection_rule",
        frozenset({"rules"}),
        positionals=("rule_id",),
        description="Execute one rule",
    ),
    CommandSpec(
        ("rules", "run-many"), "execute_multiple_rules", frozenset({"rules"}), description="Execute multiple rules"
    ),
    CommandSpec(
        ("rules", "mitre"),
        "search_rules_by_mitre_attack",
        frozenset({"rules"}),
        positionals=("tactic",),
        description="Find rules by MITRE tactic",
    ),
    CommandSpec(("rules", "stats"), "get_rule_statistics", frozenset({"rules"}), description="Show rule statistics"),
    CommandSpec(
        ("rules", "category"),
        "hunt_with_rule_category",
        frozenset({"rules"}),
        positionals=("category",),
        description="Hunt a rule category",
    ),
    CommandSpec(
        ("rules", "validate"),
        "validate_rule_for_data",
        frozenset({"rules"}),
        positionals=("rule_id", "index"),
        description="Validate a rule against data",
    ),
    CommandSpec(
        ("rules", "suggest"),
        "suggest_rules_for_data",
        frozenset({"rules"}),
        positionals=("index",),
        description="Suggest rules for indexed data",
    ),
)

ANALYSIS_SPECS = (
    CommandSpec(
        ("analysis", "results"),
        "analyze_search_results",
        frozenset({"analysis"}),
        description="Analyze search-result JSON",
    ),
    CommandSpec(
        ("analysis", "report"),
        "generate_investigation_report",
        frozenset({"analysis", "investigation"}),
        description="Generate an investigation report",
    ),
    CommandSpec(
        ("analysis", "kill-chain"),
        "analyze_kill_chain_stage",
        frozenset({"analysis"}),
        description="Analyze a kill-chain stage",
    ),
    CommandSpec(
        ("analysis", "kill-chain-overview"),
        "get_kill_chain_overview",
        frozenset({"analysis"}),
        description="Show kill-chain guidance",
    ),
    CommandSpec(
        ("analysis", "map-kill-chain"),
        "map_events_to_kill_chain",
        frozenset({"analysis"}),
        description="Map event JSON to kill-chain stages",
    ),
)

ESQL_HUNT_SPECS = (
    CommandSpec(
        ("esql-hunt", "list"),
        "list_esql_hunts",
        frozenset({"esql"}),
        description="List curated ES|QL hunts",
        availability="Elasticsearch 8.11+",
    ),
    CommandSpec(
        ("esql-hunt", "show"),
        "get_esql_hunt_details",
        frozenset({"esql"}),
        positionals=("rule_id",),
        description="Show a curated ES|QL hunt",
        availability="Elasticsearch 8.11+",
    ),
    CommandSpec(
        ("esql-hunt", "run"),
        "execute_esql_hunt",
        frozenset({"esql"}),
        positionals=("rule_id",),
        description="Execute a curated ES|QL hunt",
        availability="Elasticsearch 8.11+",
    ),
    CommandSpec(
        ("esql-hunt", "indices"),
        "discover_esql_indices",
        frozenset({"esql"}),
        description="Discover ES|QL-compatible indices",
        availability="Elasticsearch 8.11+",
    ),
    CommandSpec(
        ("esql-hunt", "history"),
        "get_esql_execution_history",
        frozenset({"esql"}),
        description="Show ES|QL execution history",
        availability="Elasticsearch 8.11+",
    ),
    CommandSpec(
        ("esql-hunt", "support"),
        "check_esql_support",
        frozenset({"esql"}),
        description="Check ES|QL support",
        availability="Elasticsearch 8.11+",
    ),
    CommandSpec(
        ("esql-hunt", "process"),
        "hunt_suspicious_process_activity",
        frozenset({"esql"}),
        description="Run the process-activity ES|QL hunt",
        availability="Elasticsearch 8.11+",
    ),
)

PROMPT_SPECS = (
    CommandSpec(
        ("prompt", "list"), "show_investigation_prompts", frozenset({"prompts"}), description="List guided prompts"
    ),
    CommandSpec(
        ("prompt", "start"),
        "start_guided_investigation",
        frozenset({"prompts"}),
        description="Start a guided investigation",
    ),
    CommandSpec(
        ("prompt", "run"),
        "investigate_with_prompt",
        frozenset({"prompts"}),
        positionals=("prompt_id",),
        description="Run a prompt query",
    ),
    CommandSpec(
        ("prompt", "query"),
        "get_investigation_query",
        frozenset({"prompts"}),
        positionals=("prompt_id",),
        description="Show a prompt query",
    ),
    CommandSpec(("prompt", "triage"), "quick_triage", frozenset({"prompts"}), description="Run quick triage"),
)
```

- [ ] **Step 4: Aggregate these specifications**

Append `RULE_SPECS + ANALYSIS_SPECS + ESQL_HUNT_SPECS + PROMPT_SPECS` to `COMMAND_SPECS`.

- [ ] **Step 5: Delegate legacy rules, detect, and deterministic analyse**

Replace:

- `_cmd_detect` with `execute_detection_rule` using `rule_id`, `index`, `timeframe_minutes`, and `size`.
- `_cmd_rules` with `list_detection_rules` using all existing filters and limits.
- deterministic `_cmd_analyse` with `analyze_search_results` through group `analysis` and `verify_connection=False` behavior supplied by the CLI runtime.

Keep `_cmd_analyse_mcp` unchanged.

- [ ] **Step 6: Test rule execution and legacy formatting**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_command_catalog.py tests/cli/test_cli_commands.py tests/test_execute_multiple_rules.py tests/test_validate_rule_field_population.py tests/test_report_synthesis.py -q
```

Expected: PASS.

- [ ] **Step 7: Commit detection and analysis parity**

```bash
git add src/cli/commands/rules.py src/cli/commands/__init__.py src/cli/main.py tests/cli/test_cli_command_catalog.py tests/cli/test_cli_commands.py
git commit -m "feat(cli): expose rule analysis and guided hunt tools"
```

---

### Task 9: Add Complete PCAP and Chainsaw Coverage

**Files:**
- Create: `src/cli/commands/forensics.py`
- Modify: `src/tools/wireshark_tools.py:267-283,680-704`
- Modify: `src/cli/commands/__init__.py`
- Modify: `src/cli/main.py:714-818,1400-1489`
- Create: `tests/cli/test_cli_forensics.py`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Write forensic routing and compatibility tests**

Create `tests/cli/test_cli_forensics.py`:

```python
import pytest

from src.cli.commands import COMMAND_REGISTRY


@pytest.mark.parametrize(
    ("path", "tool"),
    [
        (("pcap", "baseline"), "build_baseline"),
        (("pcap", "anomalies"), "hunt_anomalies"),
        (("pcap", "extract"), "extract_objects"),
        (("pcap", "generate-iocs"), "generate_iocs"),
        (("pcap", "report"), "generate_report"),
        (("pcap", "decode"), "decode_traffic"),
        (("chainsaw", "iterative"), "iterative_hunt"),
        (("chainsaw", "pyramid-guide"), "get_pyramid_of_pain_guide"),
        (("chainsaw", "diamond-guide"), "get_diamond_model_guide"),
    ],
)
def test_new_forensic_routes(path, tool) -> None:
    assert COMMAND_REGISTRY.resolve(list(path)).tool == tool
```

Extend subprocess help tests to assert the original actions `overview`, `beaconing`, `lateral`, `sessions`, `iocs`, `hunt`, `search`, and `status` still appear.

- [ ] **Step 2: Run tests and verify new routes fail**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_forensics.py tests/cli/test_cli_commands.py -q
```

Expected: FAIL for the new actions.

- [ ] **Step 3: Register every Wireshark MCP tool**

Create `src/cli/commands/forensics.py`:

```python
from src.cli.catalog import CommandSpec


PCAP_SPECS = (
    CommandSpec(
        ("pcap", "overview"),
        "pcap_overview",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Summarize a PCAP",
    ),
    CommandSpec(
        ("pcap", "baseline"),
        "build_baseline",
        frozenset({"pcap"}),
        positionals=("pcap_path", "baseline_name"),
        description="Build a network baseline",
    ),
    CommandSpec(
        ("pcap", "iocs"),
        "hunt_iocs",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Hunt IoCs in a PCAP",
    ),
    CommandSpec(
        ("pcap", "anomalies"),
        "hunt_anomalies",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Hunt network anomalies",
    ),
    CommandSpec(
        ("pcap", "sessions"),
        "track_sessions",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Track network sessions",
    ),
    CommandSpec(
        ("pcap", "extract"),
        "extract_objects",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Extract protocol objects",
    ),
    CommandSpec(
        ("pcap", "beaconing"),
        "detect_beaconing",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Detect beaconing",
    ),
    CommandSpec(
        ("pcap", "lateral"),
        "detect_lateral_movement",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Detect lateral movement",
    ),
    CommandSpec(
        ("pcap", "generate-iocs"),
        "generate_iocs",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Generate PCAP IoCs",
    ),
    CommandSpec(
        ("pcap", "report"),
        "generate_report",
        frozenset({"pcap"}),
        positionals=("pcap_path",),
        description="Generate a PCAP report",
    ),
    CommandSpec(
        ("pcap", "decode"),
        "decode_traffic",
        frozenset({"pcap"}),
        positionals=("pcap_path", "port", "protocol"),
        description="Decode traffic on a non-standard port",
    ),
)

CHAINSAW_SPECS = (
    CommandSpec(
        ("chainsaw", "hunt"),
        "hunt_with_sigma_rules",
        frozenset({"chainsaw"}),
        positionals=("evtx_path",),
        description="Hunt EVTX with Sigma",
    ),
    CommandSpec(
        ("chainsaw", "search"),
        "search_ioc_in_evtx",
        frozenset({"chainsaw"}),
        positionals=("evtx_path", "ioc"),
        description="Search EVTX for an IoC",
    ),
    CommandSpec(
        ("chainsaw", "iterative"),
        "iterative_hunt",
        frozenset({"chainsaw"}),
        positionals=("evtx_path",),
        description="Run iterative EVTX hunting",
    ),
    CommandSpec(
        ("chainsaw", "pyramid-guide"),
        "get_pyramid_of_pain_guide",
        frozenset({"chainsaw"}),
        description="Show Pyramid of Pain guidance",
    ),
    CommandSpec(
        ("chainsaw", "diamond-guide"),
        "get_diamond_model_guide",
        frozenset({"chainsaw"}),
        description="Show Diamond Model guidance",
    ),
)
```

Append `PCAP_SPECS + CHAINSAW_SPECS` to `COMMAND_SPECS`.

- [ ] **Step 4: Make stored object extraction destination-scoped**

Extend the existing `extract_objects` MCP tool signature in `src/tools/wireshark_tools.py` without changing its default metadata-only behavior:

```python
def extract_objects(
    pcap_path: str,
    protocol: str = "http",
    store_files: bool = False,
    output_directory: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
```

Pass those arguments to `_extract_objects`. In `_extract_objects`, retain the current temporary-directory metadata path when `store_files=False`. When `store_files=True`:

```python
if not output_directory:
    return {"error": "store_files=true requires output_directory"}
destination = Path(output_directory).expanduser().resolve()
if destination.exists() and not destination.is_dir():
    return {"error": f"Output destination is not a directory: {destination}"}
if destination.exists() and any(destination.iterdir()) and not force:
    return {
        "error": f"Output directory is not empty: {destination}; rerun with --force",
        "output_directory": str(destination),
    }
destination.mkdir(parents=True, exist_ok=True)
results = self.object_extractor.extract_objects(
    pcap_path=pcap_path,
    output_dir=str(destination),
    protocol=protocol,
    compute_hash=True,
)
```

Return `output_directory` in the MCP payload. Do not remove or recursively clean the destination before extraction; even with `force`, tshark may replace only colliding files under that exact analyst-selected directory. Add focused tests in `tests/wireshark/test_mcp_tools.py` for metadata-only default, rejection of a missing destination, refusal of a non-empty destination without force, and successful extraction into `tmp_path` with force. The schema-derived CLI exposes `--output-directory`, `--store-files`, and the common `--force`; the Task 2 policy independently rejects generic calls that request storage without a destination.

- [ ] **Step 5: Preserve old PCAP and Chainsaw flags through explicit legacy adapters**

Keep the existing parsers for old PCAP/Chainsaw actions, but replace private calls with these mappings:

| Legacy action | MCP tool | Compatibility transformation |
|---|---|---|
| `pcap overview` | `pcap_overview` | `pcap_path=args.pcap` |
| `pcap beaconing` | `detect_beaconing` | `min_connections` unchanged |
| `pcap lateral` | `detect_lateral_movement` | `internal_only=True` |
| `pcap sessions` | `track_sessions` | `protocol` unchanged |
| `pcap iocs` | `hunt_iocs` | rename `indicators` to `iocs` |
| `chainsaw hunt` | `hunt_with_sigma_rules` | preserve paths, mapping, and limit |
| `chainsaw search` | `search_ioc_in_evtx` | rename `keyword` to `ioc` and set `ioc_type="keyword"` |
| `chainsaw status` | local status | retain current local binary/rule readiness code |

Route only the new PCAP/Chainsaw actions through the grouped parser before the legacy parser. Existing action syntax remains valid.

- [ ] **Step 6: Verify auto-capture and forensic behavior**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_forensics.py tests/cli/test_cli_commands.py tests/wireshark tests/test_decode_traffic.py tests/test_chainsaw_path_resolution.py -q
```

Expected: PASS without requiring tshark for mocked unit tests.

- [ ] **Step 7: Commit forensic parity**

```bash
git add src/cli/commands/forensics.py src/cli/commands/__init__.py src/cli/main.py src/tools/wireshark_tools.py tests/cli/test_cli_forensics.py tests/cli/test_cli_commands.py tests/wireshark/test_mcp_tools.py
git commit -m "feat(cli): expose complete PCAP and EVTX workflows"
```

---

### Task 10: Add Velociraptor, osquery, and Correlation Commands

**Files:**
- Create: `src/cli/commands/endpoint.py`
- Modify: `src/cli/commands/__init__.py`
- Create: `tests/cli/test_cli_endpoint.py`
- Test: `tests/tools/test_velociraptor_tools.py`
- Test: `tests/test_osquery.py`
- Test: `tests/test_cross_correlation.py`

- [ ] **Step 1: Write conditional endpoint catalog tests**

Create `tests/cli/test_cli_endpoint.py`:

```python
import pytest

from src.cli.commands import COMMAND_REGISTRY


@pytest.mark.parametrize(
    ("path", "tool"),
    [
        (("endpoint", "velociraptor", "clients"), "velociraptor_list_clients"),
        (("endpoint", "velociraptor", "processes"), "velociraptor_pslist"),
        (("endpoint", "velociraptor", "evtx"), "velociraptor_evtx"),
        (("endpoint", "velociraptor", "collect"), "velociraptor_collect_artifact"),
        (("endpoint", "velociraptor", "results"), "velociraptor_get_collection_results"),
        (("endpoint", "osquery", "processes"), "osquery_processes"),
        (("endpoint", "osquery", "query"), "osquery_query"),
        (("correlate", "siem-endpoint"), "correlate_siem_with_endpoint"),
        (("correlate", "timeline"), "build_unified_timeline"),
    ],
)
def test_endpoint_and_correlation_routes(path, tool) -> None:
    spec = COMMAND_REGISTRY.resolve(list(path))
    assert spec.tool == tool
    assert spec.availability
```

- [ ] **Step 2: Run the test and verify missing routes**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_endpoint.py -q
```

Expected: FAIL.

- [ ] **Step 3: Register every Velociraptor and osquery tool**

Create `src/cli/commands/endpoint.py`:

```python
from src.cli.catalog import CommandSpec


def vr(path: str, tool: str, *positionals: str) -> CommandSpec:
    return CommandSpec(
        ("endpoint", "velociraptor", path),
        tool,
        frozenset({"velociraptor"}),
        positionals=positionals,
        description=f"Velociraptor {path.replace('-', ' ')}",
        availability="VELOCIRAPTOR_API_CONFIG",
    )


VELOCIRAPTOR_SPECS = (
    vr("clients", "velociraptor_list_clients"),
    vr("client", "velociraptor_client_info", "hostname"),
    vr("processes", "velociraptor_pslist", "client_id"),
    vr("network", "velociraptor_netstat", "client_id"),
    vr("users", "velociraptor_users", "client_id"),
    vr("groups", "velociraptor_groups", "client_id"),
    vr("mounts", "velociraptor_mounts", "client_id"),
    vr("scheduled-tasks", "velociraptor_scheduled_tasks", "client_id"),
    vr("services", "velociraptor_services", "client_id"),
    vr("prefetch", "velociraptor_prefetch", "client_id"),
    vr("shimcache", "velociraptor_shimcache", "client_id"),
    vr("amcache", "velociraptor_amcache", "client_id"),
    vr("userassist", "velociraptor_userassist", "client_id"),
    vr("bam", "velociraptor_bam", "client_id"),
    vr("shellbags", "velociraptor_shellbags", "client_id"),
    vr("recentdocs", "velociraptor_recentdocs", "client_id"),
    vr("downloads", "velociraptor_evidence_of_download", "client_id"),
    vr("mft", "velociraptor_ntfs_mft", "client_id"),
    vr("autoruns", "velociraptor_autoruns", "client_id"),
    vr("lnk", "velociraptor_lnk", "client_id"),
    vr("evtx", "velociraptor_evtx", "client_id"),
    vr("srum", "velociraptor_srum", "client_id"),
    vr("collect", "velociraptor_collect_artifact", "client_id", "artifact"),
    vr(
        "results",
        "velociraptor_get_collection_results",
        "client_id",
        "flow_id",
        "artifact",
    ),
    vr("artifacts", "velociraptor_list_artifacts"),
)

OSQUERY_SPECS = (
    CommandSpec(
        ("endpoint", "osquery", "processes"),
        "osquery_processes",
        frozenset({"osquery"}),
        description="List endpoint processes",
        availability="local osqueryi binary",
    ),
    CommandSpec(
        ("endpoint", "osquery", "sockets"),
        "osquery_sockets",
        frozenset({"osquery"}),
        description="List endpoint sockets",
        availability="local osqueryi binary",
    ),
    CommandSpec(
        ("endpoint", "osquery", "users"),
        "osquery_users",
        frozenset({"osquery"}),
        description="List endpoint users",
        availability="local osqueryi binary",
    ),
    CommandSpec(
        ("endpoint", "osquery", "query"),
        "osquery_query",
        frozenset({"osquery"}),
        positionals=("sql",),
        description="Run a validated read-only SELECT",
        availability="local osqueryi binary",
    ),
)

CORRELATION_SPECS = (
    CommandSpec(
        ("correlate", "siem-endpoint"),
        "correlate_siem_with_endpoint",
        frozenset({"velociraptor", "correlation"}),
        description="Pivot SIEM IoCs to an endpoint",
        availability="Elasticsearch and Velociraptor",
    ),
    CommandSpec(
        ("correlate", "endpoint-siem"),
        "endpoint_to_siem_pivot",
        frozenset({"velociraptor", "correlation"}),
        description="Pivot endpoint IoCs to SIEM",
        availability="Elasticsearch and Velociraptor",
    ),
    CommandSpec(
        ("correlate", "endpoint-ioc"),
        "endpoint_hunt_from_ioc",
        frozenset({"velociraptor", "correlation"}),
        positionals=("ioc_value", "ioc_type"),
        description="Hunt an IoC on an endpoint",
        availability="Velociraptor",
    ),
    CommandSpec(
        ("correlate", "time"),
        "correlate_by_time",
        frozenset({"correlation"}),
        positionals=("start", "end"),
        description="Correlate stored events by time",
        availability="active or selected investigation",
    ),
    CommandSpec(
        ("correlate", "timeline"),
        "build_unified_timeline",
        frozenset({"correlation"}),
        description="Build a unified investigation timeline",
        availability="active or selected investigation",
    ),
)
```

These positional names match the current MCP signatures exactly: collection accepts `client_id`, `artifact`, and optional `parameters`; result retrieval requires `client_id`, `flow_id`, and `artifact`, followed by optional `fields`, `max_retries`, and `retry_delay`. Keep the schema-derived optional flags rather than adding CLI-only aliases.

- [ ] **Step 4: Aggregate endpoint specifications**

Append `VELOCIRAPTOR_SPECS + OSQUERY_SPECS + CORRELATION_SPECS` to `COMMAND_SPECS`.

- [ ] **Step 5: Ensure unavailable tools return exit code 3**

In grouped dispatch, catch `CapabilityUnavailable` through the existing `CLIError` boundary. Extend the exception message using `spec.availability`:

```python
try:
    result = runtime.call(
        parsed.spec.tool,
        parsed.arguments,
        assume_yes=parsed.assume_yes,
    )
except CapabilityUnavailable as exc:
    if parsed.spec.availability:
        raise CapabilityUnavailable(f"{exc}. Requirement: {parsed.spec.availability}") from exc
    raise
```

- [ ] **Step 6: Verify confirmation and optional degradation**

Add tests that:

- `endpoint velociraptor collect` without `--yes` exits 4 before client construction.
- The same command with `--yes` reaches a mocked runtime.
- Missing Velociraptor and osquery tools exit 3 with the named prerequisite.
- `endpoint osquery query "DELETE FROM processes"` is rejected by the existing SQL sanitizer.
- `correlate time` and `correlate timeline` work without Velociraptor registration.

Run:

```bash
uv run python -m pytest tests/cli/test_cli_endpoint.py tests/tools/test_velociraptor_tools.py tests/test_osquery.py tests/test_cross_correlation.py tests/test_vr_gate_split.py -q
```

Expected: PASS.

- [ ] **Step 7: Commit endpoint and correlation parity**

```bash
git add src/cli/commands/endpoint.py src/cli/commands/__init__.py src/cli/main.py tests/cli/test_cli_endpoint.py
git commit -m "feat(cli): add endpoint forensics and correlation commands"
```

---

### Task 11: Add Threat Intelligence with Preview-First External Writes

**Files:**
- Create: `src/cli/commands/intel.py`
- Modify: `src/cli/commands/__init__.py`
- Modify: `src/cli/policy.py`
- Create: `tests/cli/test_cli_intel.py`
- Test: `tests/tools/test_threat_intel_tools.py`

- [ ] **Step 1: Write preview and push tests**

Create `tests/cli/test_cli_intel.py`:

```python
from unittest.mock import MagicMock

import pytest

from src.cli.commands import COMMAND_REGISTRY
from src.cli.errors import ConfirmationRequired
from src.cli.policy import confirm_cli_operation, require_cli_permission


def test_all_threat_intel_tools_have_curated_paths() -> None:
    expected = {
        ("intel", "enrich"): "enrich_iocs",
        ("intel", "lookup"): "lookup_ioc",
        ("intel", "status"): "get_enrichment_status",
        ("intel", "misp-export"): "export_to_misp",
        ("intel", "misp-search"): "search_misp",
    }
    for path, tool in expected.items():
        assert COMMAND_REGISTRY.resolve(list(path)).tool == tool


def test_misp_export_defaults_to_preview() -> None:
    require_cli_permission("export_to_misp", {"push": False}, assume_yes=False)
    with pytest.raises(ConfirmationRequired):
        require_cli_permission("export_to_misp", {"push": True}, assume_yes=False)


def test_interactive_confirmation_returns_authorization_for_runtime_call() -> None:
    approved = confirm_cli_operation(
        "export_to_misp",
        {"push": True},
        assume_yes=False,
        input_fn=lambda _prompt: "yes",
    )
    assert approved is True
```

- [ ] **Step 2: Run tests and verify catalog failure**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_intel.py -q
```

Expected: catalog assertion FAIL.

- [ ] **Step 3: Register all threat-intelligence tools**

Create `src/cli/commands/intel.py`:

```python
from src.cli.catalog import CommandSpec


INTEL_SPECS = (
    CommandSpec(
        ("intel", "enrich"), "enrich_iocs", frozenset({"intel", "investigation"}), description="Enrich stored IoCs"
    ),
    CommandSpec(
        ("intel", "lookup"),
        "lookup_ioc",
        frozenset({"intel"}),
        positionals=("ioc_type", "ioc_value"),
        description="Look up one IoC",
    ),
    CommandSpec(
        ("intel", "status"), "get_enrichment_status", frozenset({"intel"}), description="Show configured providers"
    ),
    CommandSpec(
        ("intel", "misp-export"),
        "export_to_misp",
        frozenset({"intel", "investigation"}),
        fixed_args=(("push", False),),
        description="Preview a MISP event",
    ),
    CommandSpec(
        ("intel", "misp-push"),
        "export_to_misp",
        frozenset({"intel", "investigation"}),
        fixed_args=(("push", True),),
        description="Push a MISP event",
    ),
    CommandSpec(
        ("intel", "misp-search"),
        "search_misp",
        frozenset({"intel"}),
        positionals=("ioc_value",),
        description="Search MISP",
    ),
)
```

Keep preview and push as separate command paths. `misp-push` always requires `--yes` or an interactive confirmation added below.

- [ ] **Step 4: Add an interactive confirmation path**

Add to `src/cli/policy.py`:

```python
def confirm_cli_operation(
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    assume_yes: bool,
    input_fn=input,
) -> bool:
    try:
        require_cli_permission(tool_name, arguments, assume_yes=assume_yes)
    except ConfirmationRequired as exc:
        answer = input_fn(f"{exc}. Continue? [y/N] ").strip().lower()
        if answer not in {"y", "yes"}:
            raise
        return True
    return assume_yes
```

Update grouped dispatch around the final tool call:

```python
assume_yes = parsed.assume_yes
if sys.stdin.isatty():
    assume_yes = confirm_cli_operation(
        parsed.spec.tool,
        parsed.arguments,
        assume_yes=assume_yes,
    )
else:
    require_cli_permission(
        parsed.spec.tool,
        parsed.arguments,
        assume_yes=assume_yes,
    )
result = runtime.call(
    parsed.spec.tool,
    parsed.arguments,
    assume_yes=assume_yes,
)
```

Import both policy helpers locally beside grouped dispatch. This allows an accepted TTY prompt to authorize the runtime call once; non-interactive pipelines never prompt or hang.

- [ ] **Step 5: Test intel tools and filtering**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_intel.py tests/tools/test_threat_intel_tools.py tests/clients/test_threat_intel_client.py tests/test_enrich_scoping.py tests/test_export_to_misp_filtering.py -q
```

Expected: PASS.

- [ ] **Step 6: Commit threat-intelligence parity**

```bash
git add src/cli/commands/intel.py src/cli/commands/__init__.py src/cli/policy.py src/cli/main.py tests/cli/test_cli_intel.py
git commit -m "feat(cli): add preview-first threat intelligence commands"
```

---

### Task 12: Add Workflow Resources, Prompts, and the Generic Safe Tool Gateway

**Files:**
- Create: `src/cli/commands/guidance.py`
- Create: `src/cli/commands/tools.py`
- Modify: `src/cli/runtime.py`
- Modify: `src/cli/commands/__init__.py`
- Modify: `src/cli/main.py`
- Create: `tests/cli/test_cli_tool_gateway.py`
- Modify: `tests/cli/test_cli_investigations.py`

- [ ] **Step 1: Write generic gateway tests**

Create `tests/cli/test_cli_tool_gateway.py`:

```python
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from src.cli.commands import COMMAND_REGISTRY
from src.cli.commands.tools import (
    call_tool,
    describe_tool,
    list_tools,
    preflight_tool_name,
)
from src.cli.errors import CapabilityUnavailable, PolicyDenied
from src.cli.runtime import CLIToolRuntime


def test_guidance_tools_have_curated_paths() -> None:
    assert COMMAND_REGISTRY.resolve(["guide", "workflow"]).tool == "get_investigation_workflow"
    assert COMMAND_REGISTRY.resolve(["guide", "next"]).tool == "get_next_step"


def test_generic_list_hides_blocked_tools_by_default() -> None:
    runtime = MagicMock()
    runtime.list_tools.return_value = [
        {"name": "smart_search", "description": "safe", "inputSchema": {}},
        {"name": "delete_index", "description": "blocked", "inputSchema": {}},
    ]
    visible = list_tools(runtime, include_blocked=False)
    assert [item["name"] for item in visible] == ["smart_search"]


def test_tool_name_preflight_runs_without_a_runtime() -> None:
    with pytest.raises(PolicyDenied):
        preflight_tool_name("delete_index", COMMAND_REGISTRY)
    preflight_tool_name("delete_index", COMMAND_REGISTRY, allow_blocked=True)
    with pytest.raises(CapabilityUnavailable, match="not classified"):
        preflight_tool_name("future_unreviewed_tool", COMMAND_REGISTRY)


def test_generic_call_validates_schema_and_policy_before_call() -> None:
    runtime = MagicMock()
    runtime.describe.return_value = {
        "name": "smart_search",
        "inputSchema": {
            "type": "object",
            "properties": {"index": {"type": "string"}, "query": {"type": "string"}},
            "required": ["index", "query"],
        },
    }
    call_tool(
        runtime,
        "smart_search",
        ["index=logs-*", "query=powershell"],
        args_json=None,
        force=False,
        interactive=False,
        assume_yes=False,
    )
    runtime.call.assert_called_once_with(
        "smart_search",
        {"index": "logs-*", "query": "powershell"},
        assume_yes=False,
    )

    with pytest.raises(PolicyDenied):
        call_tool(
            runtime,
            "delete_index",
            ["index=logs-*"],
            args_json=None,
            force=False,
            interactive=False,
            assume_yes=True,
        )


def test_runtime_lists_and_renders_fastmcp_prompts() -> None:
    mcp = FastMCP("CLI prompt test")

    @mcp.prompt
    def triage(index: str) -> str:
        return f"Triage {index}"

    runtime = CLIToolRuntime(
        groups=frozenset(),
        server_factory=lambda **_kwargs: SimpleNamespace(mcp=mcp),
    )

    assert runtime.list_prompts() == [
        {
            "name": "triage",
            "description": "",
            "arguments": [{"name": "index", "description": "", "required": True}],
        }
    ]
    assert runtime.get_prompt("triage", {"index": "logs-*"}) == [
        {
            "role": "user",
            "content": {"type": "text", "text": "Triage logs-*"},
        }
    ]
```

Append the end-to-end ownership guard to `tests/cli/test_cli_investigations.py`, where the existing `run_cli` helper already provides isolated cross-process storage:

```python
def test_cleanup_storage_is_denied_without_deleting_state(tmp_path) -> None:
    created = run_cli(tmp_path, "investigation", "create", "Keep Me")
    assert created.returncode == 0, created.stderr
    before = {path.relative_to(tmp_path): path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}

    denied = run_cli(
        tmp_path,
        "tool",
        "call",
        "cleanup_storage",
        "--yes",
    )

    assert denied.returncode == 4
    assert "cleanup_storage" in denied.stderr
    after = {path.relative_to(tmp_path): path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    assert after == before
```

- [ ] **Step 2: Run gateway tests and verify failure**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_tool_gateway.py tests/cli/test_cli_investigations.py::test_cleanup_storage_is_denied_without_deleting_state -q
```

Expected: FAIL because guidance and generic handlers do not exist; the cleanup test must fail without altering its isolated storage.

- [ ] **Step 3: Add workflow tool specifications**

Create `src/cli/commands/guidance.py`:

```python
from src.cli.catalog import CommandSpec


GUIDANCE_SPECS = (
    CommandSpec(
        ("guide", "workflow"),
        "get_investigation_workflow",
        frozenset({"guidance"}),
        description="Show the investigation workflow",
    ),
    CommandSpec(
        ("guide", "next"),
        "get_next_step",
        frozenset({"guidance"}),
        positionals=("tool_name",),
        description="Recommend the next investigation step",
    ),
)

GUIDANCE_RESOURCE_GROUPS = frozenset({"guidance", "schema", "dfir", "velociraptor"})
```

Append `GUIDANCE_SPECS` to `COMMAND_SPECS`.

- [ ] **Step 4: Add prompt discovery to the runtime**

Extend `CLIToolRuntime`:

```python
def list_prompts(self) -> list[dict[str, Any]]:
    self._ensure_loaded()
    prompts = run_sync(self._server.mcp.get_prompts())
    return [
        {
            "name": name,
            "description": getattr(prompt, "description", "") or "",
            "arguments": [
                {
                    "name": argument.name,
                    "description": argument.description or "",
                    "required": argument.required,
                }
                for argument in (prompt.to_mcp_prompt().arguments or [])
            ],
        }
        for name, prompt in sorted(prompts.items())
    ]


def get_prompt(self, name: str, arguments: dict[str, str]) -> Any:
    self._ensure_loaded()
    prompt = run_sync(self._server.mcp.get_prompt(name))
    messages = run_sync(prompt.render(arguments))
    return [message.model_dump(mode="json", exclude_none=True) for message in messages]
```

This uses the installed FastMCP 2.8 public API directly: `FastMCP.get_prompts()`, `FastMCP.get_prompt(key)`, and `Prompt.render(arguments)`. Serializing each returned MCP `PromptMessage` with Pydantic preserves roles and typed content without routing prompt objects through tool-result text normalization.

- [ ] **Step 5: Implement generic tool handlers**

Create `src/cli/commands/tools.py`:

```python
from typing import Any

from src.cli.errors import CapabilityUnavailable
from src.cli.inputs import parse_tool_arguments
from src.cli.policy import (
    BLOCKED_TOOLS,
    confirm_cli_operation,
    require_cli_permission,
)


def list_tools(runtime, *, include_blocked: bool) -> list[dict[str, Any]]:
    visible = [item for item in runtime.list_tools() if include_blocked or item["name"] not in BLOCKED_TOOLS]
    return [
        item | ({"blocked": True, "reason": BLOCKED_TOOLS[item["name"]]} if item["name"] in BLOCKED_TOOLS else {})
        for item in visible
    ]


def preflight_tool_name(tool_name: str, registry, *, allow_blocked: bool = False) -> None:
    if allow_blocked and tool_name in BLOCKED_TOOLS:
        return
    require_cli_permission(tool_name, {}, assume_yes=True)
    if tool_name not in registry.tool_names:
        raise CapabilityUnavailable(f"Tool is not classified for CLI access: {tool_name}")


def describe_tool(runtime, tool_name: str) -> dict[str, Any]:
    if tool_name in BLOCKED_TOOLS:
        return {
            "name": tool_name,
            "blocked": True,
            "reason": BLOCKED_TOOLS[tool_name],
        }
    return runtime.describe(tool_name)


def call_tool(
    runtime,
    tool_name: str,
    pairs: list[str],
    *,
    args_json: str | None,
    force: bool,
    interactive: bool,
    assume_yes: bool,
) -> Any:
    require_cli_permission(tool_name, {}, assume_yes=assume_yes)
    schema = runtime.describe(tool_name)
    arguments = parse_tool_arguments(pairs, args_json, schema["inputSchema"])
    if force and "force" in schema["inputSchema"].get("properties", {}):
        arguments["force"] = True
    effective_yes = assume_yes
    if interactive:
        effective_yes = confirm_cli_operation(
            tool_name,
            arguments,
            assume_yes=assume_yes,
        )
    else:
        require_cli_permission(tool_name, arguments, assume_yes=assume_yes)
    return runtime.call(tool_name, arguments, assume_yes=effective_yes)
```

- [ ] **Step 6: Add local parser routes for tools, resources, and prompts**

Register these non-MCP meta commands directly in `src/cli/main.py` before grouped tool dispatch:

```text
crowdsentinel tool list [--group GROUP] [--all] [-o FORMAT]
crowdsentinel tool describe TOOL_NAME [-o FORMAT]
crowdsentinel tool call TOOL_NAME [--arg NAME=VALUE] [--args-json JSON_OR_@FILE] [--yes] [-o FORMAT]
crowdsentinel guide resources [-o FORMAT]
crowdsentinel guide read URI [-o FORMAT]
crowdsentinel guide prompts [-o FORMAT]
crowdsentinel guide prompt NAME --arg NAME=VALUE [-o FORMAT]
```

`--arg NAME=VALUE` is repeatable on tool calls and prompt rendering. `--args-json` accepts an inline object or `@path`; duplicate keys between it and `--arg` are rejected. Apply the common `--output-file PATH` and `--force` controls to all seven routes. Use `ALL_TOOL_GROUPS` for `tool list/describe/call` and `GUIDANCE_RESOURCE_GROUPS` for resource/prompt commands. Before constructing `CLIToolRuntime`, `tool call` invokes `preflight_tool_name(tool_name, COMMAND_REGISTRY)`, while `tool describe` invokes it with `allow_blocked=True`. For a blocked description, call `describe_tool(None, tool_name)` and emit its static reason without constructing a runtime; construct the runtime only for an allowed description. Blocked calls and unreviewed future tools therefore fail before any server or connector exists. Pass `interactive=sys.stdin.isatty()` to `call_tool`, so generic MISP pushes and Velociraptor collections follow the same one-time confirmation flow as curated commands.

- [ ] **Step 7: Run gateway and state-safety tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_tool_gateway.py tests/cli/test_cli_investigations.py tests/tools/test_dfir_resources.py tests/agent/test_mcp_bridge_resources.py -q
```

Expected: PASS, including exit code 4 and unchanged storage for `cleanup_storage`.

- [ ] **Step 8: Commit generic MCP/resource access**

```bash
git add src/cli/commands/guidance.py src/cli/commands/tools.py src/cli/commands/__init__.py src/cli/runtime.py src/cli/main.py tests/cli/test_cli_tool_gateway.py tests/cli/test_cli_investigations.py
git commit -m "feat(cli): add safe MCP tool and resource gateway"
```

---

### Task 13: Make Tool Classification Exhaustive and Prove Read-Only Safety

**Files:**
- Modify: `src/cli/catalog.py`
- Modify: `src/cli/commands/__init__.py`
- Create: `tests/security/test_cli_read_only_policy.py`
- Create: `tests/cli/test_cli_catalog_parity.py`
- Modify: `tests/system/test_tool_registration.py`

- [ ] **Step 1: Write parity and disjointness tests**

Create `tests/cli/test_cli_catalog_parity.py`:

```python
import asyncio
from unittest.mock import MagicMock

import pytest

import src.server as server_module
from src.cli.catalog import classified_tool_names
from src.cli.commands import COMMAND_REGISTRY
from src.cli.policy import BLOCKED_TOOLS
from src.server import SearchMCPServer


def tool_names(server) -> set[str]:
    loop = asyncio.new_event_loop()
    try:
        return set(loop.run_until_complete(server.mcp.get_tools()))
    finally:
        loop.close()


def test_curated_and_blocked_sets_are_disjoint_and_complete() -> None:
    assert COMMAND_REGISTRY.tool_names.isdisjoint(BLOCKED_TOOLS)
    assert classified_tool_names() == COMMAND_REGISTRY.tool_names | set(BLOCKED_TOOLS)


def test_base_elasticsearch_tools_are_all_classified(monkeypatch) -> None:
    client = MagicMock()
    client.config = {}
    monkeypatch.setattr(server_module, "create_search_client", lambda *args, **kwargs: client)
    server = SearchMCPServer(engine_type="elasticsearch", verify_connection=False)
    missing = tool_names(server) - classified_tool_names()
    assert not missing, f"Unclassified MCP tools: {sorted(missing)}"
```

- [ ] **Step 2: Write end-to-end safety tests**

Create `tests/security/test_cli_read_only_policy.py`:

```python
from unittest.mock import MagicMock

import pytest

import src.server as server_module
from src.cli.errors import PolicyDenied
from src.cli.runtime import CLIToolRuntime
from src.cli.policy import BLOCKED_TOOLS
from src.server import SearchMCPServer


@pytest.mark.parametrize("tool_name", sorted(BLOCKED_TOOLS))
def test_blocked_tool_never_constructs_or_calls_backend(tool_name) -> None:
    factory = MagicMock(side_effect=AssertionError("backend/server construction is forbidden"))
    runtime = CLIToolRuntime(server_factory=factory, groups={"core"})
    with pytest.raises(PolicyDenied):
        runtime.call(tool_name, {}, assume_yes=True)
    factory.assert_not_called()


def test_no_destructive_command_path_is_registered() -> None:
    from src.cli.commands import COMMAND_REGISTRY

    destructive_words = {"delete", "cleanup", "create-index", "put-alias", "index-document"}
    rendered = {"-".join(spec.path) for spec in COMMAND_REGISTRY.specs}
    assert not {path for path in rendered if any(word in path for word in destructive_words)}


def test_allowed_cluster_read_never_reaches_any_mutation_method(monkeypatch) -> None:
    client = MagicMock()
    client.config = {}
    client.get_cluster_health.return_value = {"status": "green"}
    mutation_methods = {
        "create_index",
        "delete_index",
        "index_document",
        "delete_document",
        "delete_by_query",
        "create_data_stream",
        "delete_data_stream",
        "put_alias",
        "delete_alias",
        "general_api_request",
        "eql_delete",
    }
    for method_name in mutation_methods:
        getattr(client, method_name).side_effect = AssertionError(f"mutation method reached: {method_name}")
    monkeypatch.setattr(
        server_module,
        "create_search_client",
        lambda *_args, **_kwargs: client,
    )

    runtime = CLIToolRuntime(
        groups={"core"},
        server_factory=SearchMCPServer,
    )
    assert runtime.call("get_cluster_health", {}) == {"status": "green"}
    for method_name in mutation_methods:
        getattr(client, method_name).assert_not_called()
```

- [ ] **Step 3: Run tests and verify optional gaps are reported**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_catalog_parity.py tests/security/test_cli_read_only_policy.py -q
```

Expected: FAIL listing any tool omitted from the command specification collections. Add only actual missing safe tools to the correct command module; add destructive tools only to `BLOCKED_TOOLS` with a reason.

- [ ] **Step 4: Add explicit classification metadata**

Extend `src/cli/catalog.py`:

```python
from enum import Enum

from src.cli.policy import BLOCKED_TOOLS


class ToolDisposition(str, Enum):
    CURATED = "curated"
    CONDITIONAL = "conditional"
    GENERIC_ONLY = "generic-only"
    BLOCKED = "blocked"


class ToolRisk(str, Enum):
    EVIDENCE_READ_ONLY = "evidence-read-only"
    LOCAL_STATE = "local-state"
    EXTERNAL_ACTIVE = "external-active"


STATE_AWARE_GROUPS = frozenset(
    {
        "analysis",
        "chainsaw",
        "correlation",
        "esql",
        "intel",
        "investigation",
        "osquery",
        "pcap",
        "prompts",
        "rules",
        "search",
        "velociraptor",
    }
)


def classified_tool_names() -> set[str]:
    from src.cli.commands import COMMAND_REGISTRY

    return COMMAND_REGISTRY.tool_names | set(BLOCKED_TOOLS)


def tool_disposition(tool_name: str, registry: CommandRegistry) -> ToolDisposition:
    if tool_name in BLOCKED_TOOLS:
        return ToolDisposition.BLOCKED
    specs = [spec for spec in registry.specs if spec.tool == tool_name]
    if specs and any(spec.availability for spec in specs):
        return ToolDisposition.CONDITIONAL
    if specs:
        return ToolDisposition.CURATED
    raise KeyError(f"Unclassified MCP tool: {tool_name}")
```

Add these computed metadata properties to the existing frozen `CommandSpec`. They keep risk/state/confirmation data next to the routing catalog without copying MCP input schemas:

```python
@property
def uses_investigation(self) -> bool:
    return bool(self.groups & STATE_AWARE_GROUPS)


@property
def confirmation_required(self) -> bool:
    return self.tool == "velociraptor_collect_artifact" or (
        self.tool == "export_to_misp" and self.fixed.get("push") is True
    )


@property
def risk(self) -> ToolRisk:
    if self.confirmation_required:
        return ToolRisk.EXTERNAL_ACTIVE
    if self.uses_investigation:
        return ToolRisk.LOCAL_STATE
    return ToolRisk.EVIDENCE_READ_ONLY
```

Add catalog assertions that `endpoint velociraptor collect` and `intel misp-push` are the only curated paths with `confirmation_required=True`, `intel misp-export` remains `LOCAL_STATE`, and no `BLOCKED_TOOLS` name can obtain a `CommandSpec`.

The generic-only enum is intentionally available for future MCP additions. This release should classify every currently allowed tool as curated or conditional.

- [ ] **Step 5: Exercise full optional profiles**

Add this schema-alignment helper to `tests/cli/test_cli_catalog_parity.py` and call it for every server profile constructed below:

```python
def tool_schemas(server) -> dict[str, dict]:
    loop = asyncio.new_event_loop()
    try:
        tools = loop.run_until_complete(server.mcp.get_tools())
        return {name: tool.to_mcp_tool().inputSchema or {} for name, tool in tools.items()}
    finally:
        loop.close()


def assert_registered_profile_is_classified_and_aligned(server) -> None:
    schemas = tool_schemas(server)
    assert set(schemas) <= classified_tool_names()
    for spec in COMMAND_REGISTRY.specs:
        if spec.tool not in schemas:
            continue
        properties = set(schemas[spec.tool].get("properties", {}))
        assert set(spec.positionals) <= properties, (
            spec.path,
            "unknown positional",
            set(spec.positionals) - properties,
        )
        assert set(spec.fixed) <= properties, (
            spec.path,
            "unknown fixed argument",
            set(spec.fixed) - properties,
        )
```

Add parity tests that:

1. Set `VELOCIRAPTOR_API_CONFIG` to a dummy path and assert every registered Velociraptor tool is classified without calling the connector.
2. Monkeypatch `OsqueryClient.can_execute=True` and assert all four osquery tools are classified.
3. Instantiate OpenSearch and assert ES|QL tools are absent while all registered OpenSearch tools remain classified.
4. Assert every `CRITICAL_TOOLS` entry in `tests/system/test_tool_registration.py` has a curated command.
5. Enable the Velociraptor and osquery gates together, instantiate the default Elasticsearch profile, and pass it to `assert_registered_profile_is_classified_and_aligned` to cover the full optional union in one server.

- [ ] **Step 6: Run security, parity, and registration tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_catalog_parity.py tests/security/test_cli_read_only_policy.py tests/security tests/system/test_tool_registration.py -q
```

Expected: all hermetic tests PASS; live system tests skip unless enabled.

- [ ] **Step 7: Commit the parity contract**

```bash
git add src/cli/catalog.py src/cli/commands tests/cli/test_cli_catalog_parity.py tests/security/test_cli_read_only_policy.py tests/system/test_tool_registration.py
git commit -m "test(cli): enforce MCP parity and read-only safety"
```

---

### Task 14: Finish Legacy Migration and Reduce `main.py` to Orchestration

**Files:**
- Create: `src/cli/legacy.py`
- Modify: `src/cli/main.py`
- Modify: `src/cli/parser.py`
- Modify: `tests/cli/test_cli_module_boundaries.py`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Add a size and ownership test**

Append to `tests/cli/test_cli_module_boundaries.py`:

```python
from pathlib import Path


def test_main_is_only_entrypoint_orchestration() -> None:
    source = Path("src/cli/main.py").read_text()
    assert len(source.splitlines()) < 500
    assert "def _format_table" not in source
    assert "def _cmd_pcap" not in source
    assert "def _cmd_rules" not in source
    assert "def _cmd_hunt" not in source
```

- [ ] **Step 2: Run the boundary test and verify failure**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_module_boundaries.py::test_main_is_only_entrypoint_orchestration -q
```

Expected: FAIL because legacy setup/auth/handler/parser code still occupies `main.py`.

- [ ] **Step 3: Move compatibility-only code to `legacy.py`**

Move these unchanged or already-delegating functions from `main.py` into `src/cli/legacy.py`:

- `_get_data_dir`, `_create_rule_loader`, and `_create_esql_client` only if still referenced.
- All `_cmd_*` compatibility handlers.
- `_safe_extract_tar`, `_safe_extract_zip`, and `_validate_download_url`.
- Existing setup and auth implementations.
- Legacy argparse construction.
- `_handle_cli_error`, renamed to the public `handle_cli_error` during relocation.

Rename the relocated `_build_parser` definition to `build_legacy_parser` without changing its argparse body. Expose `dispatch_legacy` exactly as follows:

```python
def dispatch_legacy(argv: list[str]) -> int:
    parser = build_legacy_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    return args.func(args)
```

Retain compatibility imports from `main.py` only for names directly imported by existing tests:

```python
from src.cli.legacy import (
    _safe_extract_tar,
    _safe_extract_zip,
    _validate_download_url,
)
```

Update tests that intentionally test setup/auth internals to import `src.cli.legacy`; do not keep broad wildcard re-exports.

- [ ] **Step 4: Make `main.py` a small orchestration boundary**

The final file should contain:

```python
import signal
import sys

from src.cli.errors import CLIError
from src.cli.legacy import dispatch_legacy, handle_cli_error
from src.cli.output import emit as _emit
from src.cli.output import emit_error as _emit_error
from src.cli.output import format_json as _format_json
from src.cli.output import format_summary as _format_summary
from src.cli.output import format_table as _format_table
from src.cli.parser import dispatch_meta_or_grouped


def _requested_output(argv: list[str]) -> str:
    for index, token in enumerate(argv):
        if token in {"-o", "--output"} and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith("--output="):
            return token.split("=", 1)[1]
    return "json"


def run(argv: list[str]) -> int:
    grouped = dispatch_meta_or_grouped(argv)
    if grouped is not None:
        return grouped
    return dispatch_legacy(argv)


def main(argv: list[str] | None = None) -> None:
    signal.signal(signal.SIGINT, lambda _sig, _frame: sys.exit(130))
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        raise SystemExit(run(argv))
    except KeyboardInterrupt:
        raise SystemExit(130)
    except CLIError as exc:
        _emit_error(exc, _requested_output(argv))
        raise SystemExit(exc.exit_code)
    except Exception as exc:
        handle_cli_error(exc)


if __name__ == "__main__":
    main()
```

Move the Task 12 meta-command routing and Task 5 grouped dispatch into `parser.py` as `dispatch_meta_or_grouped` before applying this final shape; `main.py` must contain no command-specific parser construction.

- [ ] **Step 5: Run the complete CLI suite**

Run:

```bash
uv run python -m pytest tests/cli -q
```

Expected: PASS with the same legacy exit codes and output.

- [ ] **Step 6: Run setup/archive security regressions**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_commands.py tests/security -q
```

Expected: PASS, including archive traversal and secret-handling tests.

- [ ] **Step 7: Commit the CLI decomposition**

```bash
git add src/cli/main.py src/cli/legacy.py src/cli/parser.py tests/cli
git commit -m "refactor(cli): split legacy compatibility from orchestration"
```

---

### Task 15: Update Documentation and Add End-to-End Analyst Examples

**Files:**
- Modify: `README.md`
- Modify: `HOW_TO_USE.md`
- Modify: `QUICK_START.md`
- Modify: `tests/README.md`
- Modify: `CHANGELOG.md`
- Modify: `tests/cli/test_cli_commands.py`

- [ ] **Step 1: Add failing help assertions for the documented surface**

Extend `TestCLIBasics.test_help` in `tests/cli/test_cli_commands.py`:

```python
for command in (
    "investigation",
    "search",
    "threat",
    "rules",
    "analysis",
    "intel",
    "pcap",
    "chainsaw",
    "endpoint",
    "correlate",
    "guide",
    "tool",
):
    assert command in out
```

Add group-help subprocess tests for `investigation`, `endpoint velociraptor`, and `tool`.

- [ ] **Step 2: Run help tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_commands.py::TestCLIBasics -q
```

Expected: PASS if root help was fully wired; otherwise FAIL and fix help registration before documenting it.

- [ ] **Step 3: Document the command map**

Add a CLI section to `README.md` and `HOW_TO_USE.md` containing this exact safety statement:

> The CrowdSentinel CLI treats Elasticsearch and OpenSearch as read-only evidence sources. It cannot create or delete indices, create or delete events, delete by query, mutate aliases or data streams, or issue unrestricted backend API requests.

Document the grouped commands from the design and note that `tool list --all` displays blocked names and reasons but cannot invoke them.

- [ ] **Step 4: Document the cross-tool investigation workflow**

Add this runnable example:

```bash
crowdsentinel investigation create "Suspicious PowerShell" --severity high
crowdsentinel hunt "powershell" -i "winlogbeat-*" --timeframe 1440 -o json
crowdsentinel pcap generate-iocs capture.pcap -o json
crowdsentinel chainsaw hunt ./evtx -o json
crowdsentinel investigation iocs --min-priority 2 -o table
crowdsentinel intel enrich --max-iocs 20 -o summary
crowdsentinel correlate timeline -o json
crowdsentinel analysis report --investigation-context "Suspicious PowerShell" -o json
crowdsentinel investigation close --resolution "Investigation complete"
```

Explain that the active investigation marker allows each separate process to share IoCs and timeline entries.

- [ ] **Step 5: Document generic and optional paths**

Add examples:

```bash
crowdsentinel tool list
crowdsentinel tool describe hunt_for_ioc
crowdsentinel tool call hunt_for_ioc \
  --arg index=winlogbeat-* \
  --arg ioc=203.0.113.10 \
  --arg ioc_type=ip

crowdsentinel guide resources
crowdsentinel guide read crowdsentinel://ioc-reference
crowdsentinel endpoint velociraptor clients
crowdsentinel endpoint osquery query "SELECT pid, name FROM processes LIMIT 20"
```

Document exit codes `0`, `1`, `2`, `3`, `4`, and `130`.

- [ ] **Step 6: Update tests and changelog**

In `tests/README.md` describe:

- hermetic CLI catalog/policy/state tests;
- opt-in live CLI/MCP parity;
- temporary storage isolation;
- the mutation sentinel test.

Add a `CHANGELOG.md` entry covering grouped CLI parity, persistent IoC sharing, backward compatibility, and immutable read-only backend policy.

- [ ] **Step 7: Run documentation-linked help tests**

Run:

```bash
uv run python -m pytest tests/cli/test_cli_commands.py tests/cli/test_cli_command_catalog.py -q
```

Expected: PASS.

- [ ] **Step 8: Commit documentation**

```bash
git add README.md HOW_TO_USE.md QUICK_START.md tests/README.md CHANGELOG.md tests/cli/test_cli_commands.py
git commit -m "docs: document expanded CrowdSentinel CLI"
```

---

### Task 16: Final Verification and Release Readiness

**Files:**
- Modify if required by findings: only files already listed in this plan

- [ ] **Step 1: Run formatting and lint**

Run:

```bash
uv run ruff format --check src tests harness
uv run ruff check src tests harness
```

Expected: PASS with no diagnostics. If formatting is required, run `uv run ruff format` only on files changed by this plan, then rerun both checks.

- [ ] **Step 2: Run the hermetic unit suite**

Run:

```bash
make test-unit
```

Expected: PASS; live tiers remain skipped.

- [ ] **Step 3: Run the coverage gate**

Run:

```bash
make coverage
```

Expected: PASS at or above the configured `fail_under` ratchet. New CLI modules must not reduce measured coverage below the current floor.

- [ ] **Step 4: Run security checks**

Run:

```bash
uv run bandit -c pyproject.toml -r src
uv run pre-commit run --all-files
```

Expected: PASS, including detect-secrets and the immutable CLI mutation tests.

- [ ] **Step 5: Run focused live integration when Elasticsearch is available**

Run:

```bash
make test-integration
make test-api
```

Expected: PASS with Docker or `CS_TEST_ES_URL`; otherwise report the environment prerequisite rather than claiming these tiers passed.

- [ ] **Step 6: Run the full analyst journey when all prerequisites are configured**

Run:

```bash
make test-e2e
```

Expected: PASS when Elasticsearch and the real MCP server can start. Optional Velociraptor, osquery, tshark, Chainsaw, and MISP checks must report their individual status.

- [ ] **Step 7: Verify installed CLI help and representative commands**

Run:

```bash
uv run crowdsentinel --help
uv run crowdsentinel investigation --help
uv run crowdsentinel tool list -o json
uv run crowdsentinel doctor -o json
```

Expected:

- root help contains legacy and grouped commands;
- investigation help lists lifecycle actions;
- tool-list stdout is valid JSON and omits blocked tools by default;
- doctor works without contacting external services.

- [ ] **Step 8: Review the final diff**

Run:

```bash
git diff --check
git status --short
git diff --stat origin/main...HEAD
git log --oneline --decorate -20
```

Expected: no whitespace errors, no unrelated files, and one focused commit per completed task.

- [ ] **Step 9: Commit any verification-only corrections**

If verification required changes:

```bash
git add -u src/cli src/server.py src/agent/mcp_bridge.py tests README.md HOW_TO_USE.md QUICK_START.md CHANGELOG.md
git commit -m "fix(cli): address final parity verification"
```

This stages modifications only; add a newly created correction file by its exact path before committing. If no changes were required, do not create an empty commit.

---

## Completion Checklist

- [ ] Every default and optional MCP tool is classified.
- [ ] Every allowed current tool is curated or conditional and callable through `tool call`.
- [ ] Every blocked operation is denied before server or connector construction.
- [ ] Elasticsearch/OpenSearch remains read-only from every CLI path.
- [ ] Existing flat commands and arguments retain their behavior.
- [ ] Separate CLI processes share the active investigation, IoCs, and timeline.
- [ ] Local-only commands start without a reachable search cluster.
- [ ] JSON stdout contains no progress or warning noise.
- [ ] Optional connectors produce exit code 3 with actionable remediation.
- [ ] MISP push and Velociraptor collection require explicit confirmation.
- [ ] Unit, coverage, security, and available live tiers pass.
- [ ] README, usage, quick-start, tests guide, and changelog match the shipped interface.
