"""MCP Resources and Prompts for Investigation Workflow Guidance.

This module provides workflow guidance through MCP primitives (resources and prompts)
so that ANY AI agent connecting to the MCP server knows how to use the tools properly.

Unlike CLAUDE.md or skills which are local to specific environments, these MCP
primitives are exposed by the server itself and accessible to all connected clients.
"""

from fastmcp import FastMCP

INVESTIGATION_WORKFLOW = """
# CrowdSentinel Investigation Workflow

## The Iron Law

```
NO INVESTIGATION IS COMPLETE WITHOUT ANALYSIS TOOLS
```

If you have collected data but haven't used analysis tools, the investigation is INCOMPLETE.

## Mandatory Workflow

### Phase 1: Data Collection
Use hunting tools to gather evidence:

| Tool | Use Case |
|------|----------|
| `threat_hunt_search` | IR-focused search with auto IoC extraction (PREFERRED) |
| `smart_search` | Token-efficient search with summarization |
| `execute_detection_rule` | Run EQL/Lucene detection rules |
| `execute_esql_hunt` | Run ES|QL hunting queries |
| `esql_query` | Ad-hoc ES|QL queries |
| `eql_search` | Ad-hoc EQL queries |

### Phase 1.5: Endpoint Validation (Velociraptor OR osquery)
Validate SIEM findings with live endpoint forensics. Use Velociraptor when it is
configured; otherwise use osquery — it is the fallback path for the SAME step, not
an optional extra. Do not skip endpoint validation just because Velociraptor is off.

**Velociraptor (when `VELOCIRAPTOR_API_CONFIG` is set):**

| Tool | Use Case |
|------|----------|
| `velociraptor_client_info` | Resolve hostname to client_id |
| `velociraptor_pslist` | Check if suspicious processes are still running |
| `velociraptor_netstat` | Verify suspicious network connections on endpoint |
| `velociraptor_services` | Check for persistence via services |
| `velociraptor_scheduled_tasks` | Check for persistence via scheduled tasks |
| `velociraptor_prefetch` | Evidence of execution from Prefetch |
| `velociraptor_amcache` | Evidence of execution from Amcache |
| `velociraptor_shimcache` | Evidence of execution from ShimCache |
| `velociraptor_evidence_of_download` | Check for downloaded malware |
| `velociraptor_ntfs_mft` | Search MFT for suspicious files |
| `velociraptor_srum` | Per-app exec/network history (~30 days) |

**LIVE state ≠ what HAPPENED.** `pslist`/`netstat` show only what is alive NOW; an ephemeral or
cleaned attack (processes exit, persistence reverted, AV quarantines) leaves nothing live — a
"clean live host" is NOT "nothing happened". For WHAT EXECUTED you MUST run the retrospective
tools (`velociraptor_amcache`/`shimcache`/`srum`/`ntfs_mft`/`bam`/`userassist`) and hunt Sysmon
EID 1 in `winlogbeat-*`. (`velociraptor_prefetch` is a dead end on Windows **Server** — no `.pf`
generated; use Amcache/Shimcache.)

**osquery (no Velociraptor needed — Linux/macOS/Windows osqueryi or Fleet):**

| Tool | Use Case |
|------|----------|
| `osquery_processes` | Live process list (join with sockets to pin C2 owners) |
| `osquery_sockets` | Listening/established sockets ⋈ processes |
| `osquery_users` | Local accounts / unexpected users |
| `osquery_query` | Ad-hoc SQL over any osquery virtual table |

Either way, `correlate_by_time` and `build_unified_timeline` assemble the
upstream→downstream chronology from `investigation.timeline` — they read ES +
osquery + Chainsaw + Wireshark events and require NO Velociraptor.

### Phase 2: Analysis (MANDATORY - DO NOT SKIP)

After EVERY search/hunt query, you MUST analyze the results:

1. **analyze_search_results(results, context)**
   - Extracts IoCs, maps MITRE ATT&CK, assesses severity
   - Provides recommended follow-up queries

2. **analyze_kill_chain_stage(iocs, include_hunting_suggestions)**
   - Positions attack in Cyber Kill Chain
   - Suggests previous/next stage hunting

3. **map_events_to_kill_chain(events)**
   - Maps event timeline to kill chain stages
   - Shows attack progression

### Phase 2.5: Close the Adjacency Loop (DO NOT stop after one pass)

`analyze_kill_chain_stage` returns `hunt_previous_stage` / `hunt_next_stage`
queries, and hunts return `recommended_followups`. These are NOT optional — run
them until every adjacent stage is **confirmed or excluded**. A report is the
summary of a closed loop, not a reason to stop hunting.

| Tool | Use Case |
|------|----------|
| `hunt_adjacent_stages` | Hunt the stages immediately before/after the current one |
| `hunt_by_kill_chain_stage` | Targeted hunt for a specific kill-chain stage |
| `get_host_activity_timeline` | Time-ordered activity for one host |
| `correlate_by_time` | Co-occurring SIEM+endpoint activity in a window (no VR) |
| `build_unified_timeline` | Merge all sources into one chronology (no VR) |
| `iterative_hunt` / `get_next_step` | Server-driven next-step engine |

Exit criterion: each identified stage has its adjacent stages hunted, and
pagination/coverage is either complete or explicitly logged as capped.

### Phase 3: Investigation State (RECOMMENDED — especially multi-query)

`create_investigation` is OPTIONAL but recommended (esp. multi-query): it returns an
investigation_id you thread through the hunt and into the report so all IoCs aggregate under one
case. Not required — the report can be built from analysis results alone.

1. `create_investigation(name, description, severity)` - Start tracking
2. `add_iocs_to_investigation(iocs)` - Store discovered IoCs as you find them
3. `get_shared_iocs()` - Retrieve for cross-correlation
4. `get_investigation_summary()` - Check current state

### Phase 4: Reporting (Before Concluding)

Before presenting findings to user:

```
generate_investigation_report(
    analysis_results=[analysis1, analysis2, ...],
    investigation_context="Description of what was investigated",
    investigation_id="INV-..."  # merges the investigation timeline into the report
)
```

Returns: Executive summary, aggregated IoCs, MITRE techniques (tactics resolved
from the ATT&CK map), affected hosts/users, merged timeline, severity, and
synthesized recommendations.

## Correct vs Incorrect Workflow

```
❌ WRONG: Run queries → manually summarize → present to user
❌ WRONG: Run queries → analyze → report → stop (one pass, adjacent stages never hunted)
✅ RIGHT: Run queries → analyze_search_results → analyze_kill_chain_stage
          → hunt adjacent stages (loop until confirmed/excluded)
          → generate_investigation_report → present to user
```

## Verification Checklist

Before presenting findings, verify:
- [ ] Used `analyze_search_results` on query results
- [ ] Used `analyze_kill_chain_stage` on extracted IoCs
- [ ] MITRE ATT&CK techniques identified
- [ ] Kill chain position determined
- [ ] Adjacent stages hunted until confirmed or excluded (loop closed)
- [ ] `generate_investigation_report` called — ALWAYS, with BOTH its executive summary and the report/summary
- [ ] (Optional) `create_investigation` used for multi-query cases so IoCs aggregate under one id
- [ ] Recommendations included in response
"""

RECOMMENDED_NEXT_STEPS = {
    # Data collection tools → Analysis
    "search_documents": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to extract IoCs and map to MITRE ATT&CK",
    },
    "smart_search": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to extract IoCs and assess severity",
    },
    "threat_hunt_search": {
        "next_step": "analyze_kill_chain_stage",
        "hint": "IoCs already extracted. Use analyze_kill_chain_stage() to position in kill chain",
    },
    "execute_detection_rule": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to analyze detection hits",
    },
    "execute_esql_hunt": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to analyze hunting results",
    },
    "esql_query": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to extract insights from query results",
    },
    "eql_search": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to analyze EQL matches",
    },
    "hunt_by_timeframe": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() for comprehensive analysis",
    },
    "hunt_for_ioc": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to assess IoC matches",
    },
    # Analysis tools → More analysis or reporting
    "analyze_search_results": {
        "next_step": "analyze_kill_chain_stage",
        "hint": "Use analyze_kill_chain_stage() with extracted IoCs to position in kill chain",
    },
    "analyze_kill_chain_stage": {
        "next_step": "hunt_adjacent_stages",
        "hint": "Close the loop FIRST: run the returned hunt_previous_stage/hunt_next_stage queries (or hunt_adjacent_stages) until each adjacent stage is confirmed or excluded, THEN generate_investigation_report.",
    },
    # Kill chain hunting → Analysis
    "hunt_by_kill_chain_stage": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() to analyze stage-specific findings",
    },
    "hunt_adjacent_stages": {
        "next_step": "analyze_search_results",
        "hint": "Use analyze_search_results() on each stage's results",
    },
    # Velociraptor endpoint tools → Analysis / SIEM correlation
    "velociraptor_pslist": {
        "next_step": "analyze_search_results",
        "hint": "Extract IoCs from process listing, then hunt_for_ioc() to correlate with SIEM",
    },
    "velociraptor_netstat": {
        "next_step": "hunt_for_ioc",
        "hint": "Correlate suspicious IPs/ports against SIEM logs with hunt_for_ioc()",
    },
    "velociraptor_services": {
        "next_step": "analyze_search_results",
        "hint": "Check service binaries and DLLs for suspicious paths or unsigned executables",
    },
    "velociraptor_scheduled_tasks": {
        "next_step": "analyze_search_results",
        "hint": "Analyze scheduled task commands for persistence indicators",
    },
    "velociraptor_prefetch": {
        "next_step": "hunt_for_ioc",
        "hint": "Search SIEM for matching binary names across other endpoints",
    },
    "velociraptor_amcache": {
        "next_step": "hunt_for_ioc",
        "hint": "Search SIEM for SHA1 hashes found in Amcache across other endpoints",
    },
    "velociraptor_shimcache": {
        "next_step": "analyze_search_results",
        "hint": "Cross-reference ShimCache paths with known malware locations",
    },
    "velociraptor_evidence_of_download": {
        "next_step": "hunt_for_ioc",
        "hint": "Search SIEM for the download URLs and file hashes across other endpoints",
    },
    "velociraptor_ntfs_mft": {
        "next_step": "analyze_search_results",
        "hint": "Analyze MFT entries for timestamp anomalies (timestomping) or suspicious paths",
    },
    "velociraptor_userassist": {
        "next_step": "analyze_search_results",
        "hint": "Correlate executed programs with known tools and attack frameworks",
    },
    "velociraptor_bam": {
        "next_step": "analyze_search_results",
        "hint": "Cross-reference BAM entries with other execution evidence",
    },
    "velociraptor_shellbags": {
        "next_step": "analyze_search_results",
        "hint": "Analyze folder access patterns for lateral movement indicators",
    },
    "velociraptor_recentdocs": {
        "next_step": "analyze_search_results",
        "hint": "Check for exfiltration indicators in recently accessed documents",
    },
}


class WorkflowGuidanceTools:
    """MCP resources and prompts for investigation workflow guidance."""

    def register_tools(self, mcp: FastMCP):
        """Register workflow guidance as MCP resources and prompts."""

        # Register MCP Resource: Investigation Workflow Documentation
        @mcp.resource("crowdsentinel://investigation-workflow")
        def get_investigation_workflow_resource():
            """
            Complete investigation workflow documentation for CrowdSentinel.

            Read this resource to understand the mandatory workflow for
            conducting threat hunting and incident response investigations.

            IMPORTANT: This workflow is MANDATORY. Every investigation must
            follow these phases and use the analysis tools.
            """
            return INVESTIGATION_WORKFLOW

        # Register MCP Resource: Tool Recommendations
        @mcp.resource("crowdsentinel://tool-recommendations")
        def get_tool_recommendations_resource():
            """
            Recommended next steps after using each tool.

            This resource maps each CrowdSentinel tool to its recommended
            follow-up action, ensuring complete investigations.
            """
            return RECOMMENDED_NEXT_STEPS

        # Register MCP Prompt: Investigation Starter
        @mcp.prompt("start-investigation")
        def start_investigation_prompt(description: str = "Describe the incident or threat to investigate"):
            """
            Use this prompt to start a new investigation with proper workflow.

            This ensures the investigation follows the mandatory workflow:
            1. Data Collection (hunting/search)
            2. Analysis (analyze_search_results, analyze_kill_chain_stage)
            3. State Management (create_investigation, add_iocs)
            4. Reporting (generate_investigation_report)
            """
            return f"""You are conducting a security investigation using CrowdSentinel.

## Investigation Context
{description}

## MANDATORY Workflow (DO NOT SKIP)

### Before You Start
1. Read the investigation workflow: Use `crowdsentinel://investigation-workflow` resource
2. ALWAYS finish with `generate_investigation_report()` (executive summary + summary) — mandatory
   for EVERY investigation, even a quick one.

### Phase 1: Data Collection
- Use `threat_hunt_search` (preferred) or other hunting tools
- (Recommended, multi-query) `create_investigation()` to aggregate IoCs under one investigation_id

### Phase 2: Analysis (REQUIRED)
After EVERY search query, you MUST use:
- `analyze_search_results()` - Extract IoCs, map MITRE ATT&CK
- `analyze_kill_chain_stage()` - Position attack in kill chain

### Phase 3: Reporting
Before concluding, use:
- `generate_investigation_report()` - Create comprehensive report

## Anti-Pattern Warning
```
❌ WRONG: Run queries → manually summarize → present to user
❌ WRONG: Run queries → analyze → report → stop (one pass, adjacent stages never hunted)
✅ RIGHT: Run queries → analyze_search_results → analyze_kill_chain_stage
          → hunt adjacent stages (loop until confirmed/excluded)
          → generate_investigation_report → present to user
```

Begin your investigation now, following this workflow strictly.
"""

        # Register a tool for workflow guidance
        @mcp.tool()
        def get_investigation_workflow() -> dict:
            """
            Get the mandatory investigation workflow for CrowdSentinel.

            Call this tool at the START of any investigation to understand
            the required workflow phases and tools.

            The workflow ensures comprehensive analysis by requiring:
            1. Data collection using hunting/search tools
            2. Analysis using analyze_search_results and analyze_kill_chain_stage
            3. Reporting using generate_investigation_report

            Returns:
                Complete workflow documentation with tool recommendations

            Example:
                # First thing to do when starting an investigation
                workflow = get_investigation_workflow()
                # Follow the phases described
            """
            return {
                "workflow": INVESTIGATION_WORKFLOW,
                "tool_recommendations": RECOMMENDED_NEXT_STEPS,
                "critical_reminder": (
                    "NEVER skip the analysis phase. After every search/hunt query, "
                    "you MUST use analyze_search_results() and analyze_kill_chain_stage(). "
                    "Before concluding, use generate_investigation_report()."
                ),
            }

        @mcp.tool()
        def get_next_step(tool_name: str) -> dict:
            """
            Get the recommended next step after using a specific tool.

            Call this after any search/hunting tool to know what analysis
            tool to use next.

            Args:
                tool_name: The name of the tool you just used (e.g., "smart_search")

            Returns:
                Recommended next tool and explanation

            Example:
                # After running smart_search
                next_action = get_next_step("smart_search")
                # Returns: {"next_step": "analyze_search_results", "hint": "..."}
            """
            if tool_name in RECOMMENDED_NEXT_STEPS:
                return {
                    "previous_tool": tool_name,
                    **RECOMMENDED_NEXT_STEPS[tool_name],
                    "workflow_phase": self._get_phase(tool_name),
                }
            return {
                "previous_tool": tool_name,
                "next_step": "analyze_search_results",
                "hint": "If this tool returned search results, analyze them with analyze_search_results()",
                "workflow_phase": "unknown",
            }

    def _get_phase(self, tool_name: str) -> str:
        """Determine which workflow phase a tool belongs to."""
        collection_tools = {
            "search_documents",
            "smart_search",
            "threat_hunt_search",
            "execute_detection_rule",
            "execute_esql_hunt",
            "esql_query",
            "eql_search",
            "hunt_by_timeframe",
            "hunt_for_ioc",
            "hunt_by_kill_chain_stage",
            "hunt_adjacent_stages",
        }
        endpoint_tools = {
            "velociraptor_pslist",
            "velociraptor_netstat",
            "velociraptor_services",
            "velociraptor_scheduled_tasks",
            "velociraptor_prefetch",
            "velociraptor_amcache",
            "velociraptor_shimcache",
            "velociraptor_userassist",
            "velociraptor_bam",
            "velociraptor_shellbags",
            "velociraptor_recentdocs",
            "velociraptor_evidence_of_download",
            "velociraptor_ntfs_mft",
        }
        analysis_tools = {"analyze_search_results", "analyze_kill_chain_stage", "map_events_to_kill_chain"}
        reporting_tools = {"generate_investigation_report"}

        if tool_name in collection_tools:
            return "Phase 1: Data Collection"
        if tool_name in endpoint_tools:
            return "Phase 1.5: Endpoint Validation"
        if tool_name in analysis_tools:
            return "Phase 2: Analysis"
        if tool_name in reporting_tools:
            return "Phase 4: Reporting"
        return "Unknown"
