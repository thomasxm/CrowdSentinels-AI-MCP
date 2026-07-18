# CrowdSentinel CLI–MCP Parity Design

**Date:** 2026-07-18
**Status:** Approved design direction
**Scope:** Expand the standalone `crowdsentinel` CLI to expose as many safe MCP capabilities as practical while preserving investigation state and preventing destructive changes to source evidence.

## 1. Problem Statement

CrowdSentinel's MCP server has continued to grow while its standalone CLI has not kept pace. The current CLI exposes 15 top-level commands from a single `src/cli/main.py` module of roughly 1,600 lines. Some handlers call client methods directly, some duplicate MCP-tool behavior, and some call private helper methods on tool classes. This makes feature parity manual and has already allowed the CLI and MCP interfaces to diverge.

The MCP server now declares well over 100 tool functions when Elasticsearch-only and optional endpoint integrations are counted. These cover search, detection rules, investigation state, IoC sharing, threat intelligence, schemas, guided investigations, network and EVTX forensics, Velociraptor, osquery, correlation, reporting, and workflow resources. The CLI must make these capabilities available without becoming an unsafe Elasticsearch administration client or another independently maintained implementation.

## 2. Goals

1. Give terminal users ergonomic access to all high-value, non-destructive MCP capabilities.
2. Execute the same MCP implementations from the CLI so query behavior, auto-capture, response limiting, and future fixes remain shared.
3. Persist active investigation state across separate CLI invocations so IoCs found by one tool can be consumed by another.
4. Preserve every existing CLI command and argument as a compatible alias.
5. Provide a generic, schema-aware route to safe MCP tools that do not warrant a dedicated analyst command.
6. Make CLI safety stricter than the configurable MCP safety policy: source indices and events are always read-only from the CLI.
7. Add a parity contract that makes every new MCP tool visible to CLI maintainers instead of silently drifting.
8. Keep JSON output stable for pipes and automation while retaining concise table and summary formats.

## 3. Non-Goals

- Replacing the MCP server or changing its public tool schemas.
- Turning the CLI into a full Elasticsearch/OpenSearch administration client.
- Deleting indices, data streams, aliases, documents, events, or arbitrary backend resources.
- Deleting investigation storage until persisted objects have trustworthy creator/provenance metadata.
- Automatically creating investigations without explicit analyst intent.
- Reproducing LLM orchestration in every deterministic command; the existing `analyse --mcp` agent mode remains the AI-driven path.
- Adding a second implementation of each MCP tool inside CLI handlers.

## 4. Comparable CLI Research

The design follows conventions already used by established security and MCP tools:

- Velociraptor uses hierarchical groups such as `artifacts list`, `artifacts show`, and `artifacts collect`, while also offering a generic run mode for invoking any artifact. It accepts repeated key/value arguments and supports machine-readable output. This supports CrowdSentinel's combination of curated command groups and a generic safe-tool gateway. See [Velociraptor artifact commands](https://docs.velociraptor.app/docs/cli/commands/artifacts/).
- Timesketch operates CLI commands inside an explicit sketch context, supports a global context selector, groups commands by domain, and offers JSON/text/tabular/CSV output. This closely matches CrowdSentinel's active-investigation requirement. See the [Timesketch CLI client](https://timesketch.org/guides/user/cli-client/).
- osqueryi accepts a query as a positional argument or through stdin and provides JSON output for automation. CrowdSentinel should preserve the same pipe-friendly behavior for queries and structured inputs. See [using osqueryi](https://osquery.readthedocs.io/en/4.5.0/introduction/using-osqueryi/).
- Chainsaw separates `hunt`, `search`, and `analyse` operations and supports JSON, CSV, and table-style outputs. CrowdSentinel's existing `chainsaw` and `pcap` action groups should be extended rather than replaced. See the [Chainsaw project documentation](https://github.com/WithSecureLabs/chainsaw).
- The official MCP Inspector CLI exposes tool/resource discovery and direct tool calls with repeated key/value or JSON arguments. This validates a `tool list`, `tool describe`, and `tool call` escape hatch. See [MCP Inspector CLI mode](https://github.com/modelcontextprotocol/inspector#cli-mode).

CrowdSentinel differs deliberately in one respect: administrative mutation is not merely hidden behind confirmation; it is absent from the CLI capability set.

## 5. Chosen Approach

Use a hybrid CLI:

1. **Curated command groups** provide memorable analyst workflows, typed arguments, examples, validation, and helpful output.
2. **A safe generic tool gateway** exposes classified MCP tools through `tool list`, `tool describe`, and `tool call` without requiring a bespoke parser for every long-tail tool.
3. **A shared in-process MCP runtime** invokes registered MCP tools rather than reimplementing them.
4. **A mandatory capability manifest** records the CLI disposition of every MCP tool: `curated`, `generic-only`, `blocked`, or `conditional`.

This approach combines usability with durable parity. A fully manual CLI would drift again; a generic-only CLI would be poor for daily investigations; generating all analyst syntax directly from JSON Schema would produce awkward commands for nested objects, arrays, and alternative types.

## 6. Architecture

### 6.1 Runtime flow

```text
shell arguments / stdin
        |
        v
CLI parser and curated command adapter
        |
        v
CLI capability policy  ---- deny ----> structured policy error
        |
        v
group-scoped in-process CrowdSentinel MCP runtime
        |
        v
the same registered MCP tool implementation
        |
        +----> Elasticsearch/OpenSearch (read-only)
        +----> local PCAP / EVTX / investigation storage
        +----> optional Velociraptor / osquery / threat-intel connectors
        |
        v
normalized result -> JSON / table / summary / explicit output file
```

### 6.2 Shared MCP execution

`SearchMCPServer` will gain internal construction options that leave its existing entry-point defaults unchanged:

- `verify_connection=True` remains the server default.
- CLI runtimes use `verify_connection=False`, allowing local-only commands to start without a reachable search cluster.
- An optional tool-group selector avoids loading every rule set and connector for commands that only need investigation state, PCAP, or another local capability.

The CLI runtime will discover registered tools from FastMCP and invoke them through the same async-aware mechanism already proven by `src/agent/mcp_bridge.py`. It will normalize MCP text-content errors and JSON strings into a single structured CLI result. Curated commands only translate arguments and select output; they do not contain hunting or extraction logic.

### 6.3 Proposed file boundaries

`src/cli/main.py` becomes a small entry point. Responsibilities move into focused modules:

```text
src/cli/
  main.py                 process entry point and top-level error boundary
  parser.py               root parser and command-group registration
  runtime.py              lazy in-process MCP discovery and invocation
  policy.py               immutable CLI capability/safety decisions
  catalog.py              MCP-tool classification and curated command mapping
  inputs.py               JSON, @file, stdin, list, and key=value parsing
  output.py               JSON, table, summary, file output, exit-code mapping
  commands/
    system.py             status, cluster, index/alias/data-stream read commands
    search.py             document, smart, EQL, ES|QL, and hunt commands
    rules.py              detection-rule discovery, validation, and execution
    investigation.py      active investigation and IoC lifecycle
    analysis.py           analysis, kill-chain mapping, and reports
    intel.py              enrichment and MISP operations
    schema.py             schema and asset discovery
    pcap.py               Wireshark/tshark workflows
    chainsaw.py           EVTX workflows and hunting guides
    endpoint.py           Velociraptor and osquery commands
    correlation.py        SIEM/endpoint/time/timeline pivots
    guidance.py           prompts, workflow guidance, and MCP resources
    tools.py              generic safe tool list/describe/call
    legacy.py             compatibility aliases for the old flat interface
```

The implementation plan may combine very small command modules if doing so preserves a single clear responsibility. It must not return all behavior to `main.py`.

## 7. CLI Information Architecture

### 7.1 Global behavior

The following options are available consistently where relevant:

- `--engine {elasticsearch,opensearch}`
- `--investigation ID` to resume/select an investigation before a state-aware tool call
- `--output/-o {json,table,summary}`
- `--output-file PATH` for tools that produce an explicit artifact
- `--yes` for the small set of allowed active external operations
- `--timeout SECONDS`

JSON remains the default because commands are expected to compose through pipes. Structured arguments accept, in order of precedence, an inline JSON value, `@path/to/file.json`, or stdin when the command documents stdin support. Human progress and warnings go to stderr so stdout remains parseable.

### 7.2 Command groups

| Group | Planned command coverage |
|---|---|
| `system` | system status, available capabilities, connector diagnostics |
| `cluster` | health and statistics |
| `index` | list and show index metadata only |
| `alias` | list and show aliases only |
| `data-stream` | list and show data streams only |
| `search` | raw document search/get, smart search, threat-hunt search, quick count, EQL query/status, ES\|QL query |
| `hunt` | timeframe, failed logins, process creation, IoC, host timeline, Lucene, kill-chain stage, adjacent stages |
| `esql-hunt` | list/show/run curated hunts, index discovery, history, capability check, suspicious-process hunt |
| `rules` | list/show/stats, MITRE search, execute one/many/category, validate, suggest |
| `investigation` | list/create/current/resume/summary/add-ioc/iocs/export/close/progressive disclosure |
| `analysis` | analyse results, kill-chain analysis/overview/mapping, investigation report |
| `intel` | lookup, enrich investigation IoCs, provider status, MISP search, MISP export/optional push |
| `schema` | list/show, field mapping, index detection, event-type fields |
| `assets` | discover, saved assets, indices by type, index metadata |
| `prompt` | list prompts, start guided investigation, run prompt, show query, quick triage |
| `pcap` | overview, baseline, IoC hunt, anomaly hunt, sessions, object extraction, beaconing, lateral movement, generated IoCs, report, decode |
| `chainsaw` | Sigma hunt, IoC search, iterative hunt, Pyramid of Pain guide, Diamond Model guide, local status |
| `endpoint velociraptor` | clients, client info, processes, network, users/groups/mounts, persistence and execution artefacts, EVTX/MFT/SRUM, artifact collection/results/listing |
| `endpoint osquery` | processes, sockets, users, validated read-only SQL query |
| `correlate` | SIEM-to-endpoint, endpoint-to-SIEM, endpoint IoC hunt, time correlation, unified timeline |
| `guide` | workflow, next step, resources, prompts, schema/DFIR references |
| `tool` | list, describe, and invoke any policy-allowed registered MCP tool |

Optional command groups remain visible in help but report their missing prerequisite and remediation with a distinct unavailable-capability result. They must not fail during parser construction.

### 7.3 Backward compatibility

These existing commands remain supported with their current arguments and exit behavior:

- `health`
- `indices`
- `hunt QUERY -i INDEX`
- `eql QUERY -i INDEX`
- `esql QUERY`
- `detect RULE_ID -i INDEX`
- `rules` with no action, meaning `rules list`
- `schema -i INDEX`, meaning `schema detect`
- `ioc VALUE --type TYPE -i INDEX`
- `analyse`
- `pcap ACTION`
- `chainsaw ACTION`
- `setup`
- `auth ACTION`
- `doctor`

Legacy handlers delegate to the new command adapters. They are not marked for removal in this project.

## 8. Investigation State and Cross-Tool IoC Sharing

The CLI will use the existing `InvestigationStateClient`, storage configuration, `.active` marker, smart extractor, and auto-capture helpers. It will not introduce a second state format.

### 8.1 Analyst flow

```text
crowdsentinel investigation create ...
        -> persists investigation and active ID

crowdsentinel hunt ...
        -> MCP hunt tool extracts findings
        -> existing auto-capture stores IoCs and timeline entries

crowdsentinel pcap generate-iocs ...
        -> loads the same active investigation
        -> merges/deduplicates network IoCs with provenance

crowdsentinel intel enrich ...
        -> reads stored IoCs, adds enrichment, preserves sources

crowdsentinel correlate timeline ...
        -> reads cross-source timeline and IoCs

crowdsentinel analysis report ...
        -> generates a report from the persisted investigation
```

### 8.2 State rules

1. The analyst must explicitly create or resume an investigation. Search and forensic commands still work without one, but return the existing “not captured” metadata.
2. A persisted active investigation is used by default across processes and shells.
3. `--investigation ID` selects and resumes that investigation before invoking a state-aware tool.
4. IoCs use existing type normalization, deduplication, occurrence counts, source provenance, MITRE tags, tactics, and kill-chain phases.
5. `investigation add-ioc` is the only manual evidence insertion path and records `SourceType.MANUAL` plus CLI source metadata.
6. `close` changes investigation status and clears the active marker when appropriate; it does not erase stored evidence.
7. `cleanup_storage` is unavailable through both curated and generic CLI paths because existing storage does not distinguish CLI-created investigations from MCP-created investigations reliably enough for safe deletion.

## 9. Safety Model

CLI policy is an immutable narrowing layer. `DISABLE_HIGH_RISK_OPERATIONS=false` may affect the MCP server, but it can never enable a CLI-blocked operation.

### 9.1 Permanently blocked tool calls

| Tool | Reason |
|---|---|
| `create_index` / `delete_index` | The CLI is not a backend provisioning or destruction interface. |
| `index_document` / `delete_document` / `delete_by_query` | Source events and evidence must remain untouched. |
| `create_data_stream` / `delete_data_stream` | Backend lifecycle mutation is out of scope. |
| `put_alias` / `delete_alias` | Alias mutation can redirect analyst queries and affect unrelated data. |
| `general_api_request` | An unrestricted method/path escape hatch could bypass every other policy rule. |
| `eql_delete` | The CLI cannot prove that an async search ID was created by the same CLI invocation. |
| `cleanup_storage` | Investigation creator provenance is currently insufficient for safe deletion. |

Blocked tools do not appear in normal `tool list` output. `tool list --all` may show their names and the policy reason, but `tool call` always refuses them before MCP registration or connector access.

### 9.2 Allowed state changes

- Creating, resuming, enriching, closing, and exporting CrowdSentinel investigations.
- Writing IoCs, timeline entries, reports, and explicitly requested export files under CrowdSentinel-controlled storage or an analyst-supplied path.
- Extracting PCAP objects only when an explicit output destination is supplied; existing files require `--force` and only that exact output target may be replaced.
- Initiating a Velociraptor artifact collection with `--yes`, because it actively runs a remote collection even though it does not delete evidence.
- Pushing a MISP event only with both `--push` and interactive confirmation or `--yes`. Preview/export remains the default.

No allowed operation deletes Elasticsearch/OpenSearch indices or events.

## 10. Generic Tool Gateway

The long-tail interface mirrors the MCP Inspector pattern:

```text
crowdsentinel tool list [--group GROUP] [--all]
crowdsentinel tool describe TOOL_NAME
crowdsentinel tool call TOOL_NAME --arg name=value --arg limit=50
crowdsentinel tool call TOOL_NAME --args-json @params.json
```

Rules:

1. Tool schemas come from the registered FastMCP tool, not a hand-maintained duplicate.
2. The capability manifest is checked before runtime creation.
3. Values are converted according to the MCP input schema; ambiguous objects and arrays require JSON.
4. Unknown arguments are rejected locally with the accepted schema displayed.
5. Curated tools may also be called generically, producing the same normalized output.
6. Conditional tools explain which connector, binary, or environment variable is missing.
7. Resources use `guide resources` and `guide read URI`; prompts use `guide prompts` and a prompt-specific command rather than masquerading as tools.

## 11. Output and Errors

### 11.1 Output contract

- `json`: complete structured result, stable enough for `jq` and pipes.
- `table`: bounded human-readable rows for lists and event samples.
- `summary`: one compact finding/status summary.
- Large outputs continue to carry the MCP response-limiting metadata.
- Progress, connector notices, and warnings go to stderr.
- Secrets, auth headers, certificates, and raw credentials are never included in formatted output.

### 11.2 Exit behavior

- `0`: command completed successfully.
- `1`: runtime, connector, validation, or serialization failure.
- `2`: no findings for legacy hunt/IoC semantics; argparse also retains its conventional usage-error code.
- `3`: capability unavailable because an optional dependency or connector is missing.
- `4`: denied by immutable CLI safety policy.
- `130`: interrupted by the user.

MCP error content is converted into actionable stderr text and a structured JSON error when JSON output was requested.

## 12. Parity Contract

`src/cli/catalog.py` will classify every tool discoverable from each supported server profile:

- base Elasticsearch
- OpenSearch
- Elasticsearch with Velociraptor
- Elasticsearch with osquery
- full optional profile

Each tool has exactly one disposition:

- `curated`: dedicated command path plus generic access
- `generic-only`: generic safe access
- `conditional`: dedicated or generic access gated by runtime capability
- `blocked`: never executable by CLI, with a documented reason

A test compares registered MCP tool names against this catalog. It fails when a tool is missing, classified twice, or marked allowed without a callable CLI route. This is the primary mechanism preventing future drift.

The catalog also records command path, tool group, risk level, connector prerequisites, whether it uses investigation state, and whether confirmation is required. It contains no duplicated input schema.

## 13. Testing Strategy

### 13.1 Hermetic unit tests

- Parser tests for every curated command path and legacy alias.
- Input coercion tests for scalars, repeated values, JSON, `@file`, and stdin.
- Output tests for JSON purity, stderr separation, table bounds, summaries, and secret redaction.
- Policy tests proving every permanently blocked tool is denied regardless of environment variables or generic invocation.
- Catalog tests proving every tool has exactly one disposition.
- Runtime tests using fake FastMCP tools for synchronous, asynchronous, successful, truncated, unavailable, and MCP-text-error results.

### 13.2 State integration tests

Using a temporary `CROWDSENTINEL_STORAGE_PATH`:

1. Create an investigation in one subprocess.
2. Run mocked Elasticsearch auto-capture in a second subprocess.
3. Run mocked Wireshark or Chainsaw capture in a third subprocess.
4. Read shared IoCs and the unified timeline in a fourth subprocess.
5. Assert deduplication, source provenance, active-ID persistence, and no writes outside the temporary state directory.

### 13.3 CLI/MCP parity tests

- Instantiate the same server profiles used by system tool-registration tests.
- Compare discovered tools with the CLI catalog.
- Invoke representative tools through both FastMCP and CLI runtime adapters and compare normalized payloads.
- Assert the CLI never connects to Elasticsearch for `--help`, catalog inspection, local investigation commands, or local forensic commands that do not need it.

### 13.4 Live tiers

- Existing integration/API/E2E markers remain opt-in.
- A live Elasticsearch test verifies read-only search, rule execution, and auto-capture.
- Optional environment-gated tests cover tshark, Chainsaw, Velociraptor, osquery, and MISP preview.
- A destructive sentinel test monkeypatches client mutation methods to fail if any CLI command reaches them.

## 14. Documentation

Update the README, quick start, usage guide, CLI `--help`, and testing guide with:

- the grouped command map;
- an end-to-end investigation example showing cross-process IoC sharing;
- JSON piping examples;
- optional connector prerequisites;
- the immutable read-only Elasticsearch policy;
- MISP/Velociraptor confirmation behavior;
- the generic tool gateway;
- compatibility examples for all legacy commands.

Generated or snapshot-tested help output should be used where practical so docs and parser behavior cannot drift silently.

## 15. Acceptance Criteria

1. Every registered MCP tool is classified by the CLI parity contract.
2. Every allowed high-value tool has a curated command or an intentional generic-only classification.
3. Every current CLI invocation remains accepted and delegates to shared behavior.
4. IoCs captured by Elasticsearch, Chainsaw, Wireshark, Velociraptor, or osquery commands are available to later CLI commands through the same active investigation.
5. Generic invocation cannot bypass policy.
6. No CLI route can create/delete indices, create/delete source documents, delete by query, mutate aliases/data streams, issue unrestricted backend requests, or clean shared investigation storage.
7. Local-only commands do not require a reachable Elasticsearch/OpenSearch cluster.
8. Optional integrations fail with an actionable unavailable-capability message.
9. JSON stdout is valid and contains no progress noise.
10. Unit, CLI, security, storage, and parity tests pass; live tiers pass when their dependencies are configured.

## 16. Design Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Starting the complete MCP server makes every CLI call slow | Register only the tool group needed by the selected command and skip eager connection verification. |
| Generic tool calls bypass curated validation | Apply immutable policy first, then validate against the MCP input schema before invocation. |
| MCP and CLI output wrappers differ | Normalize at one runtime boundary and compare representative MCP/CLI payloads in tests. |
| Active investigation state surprises users | Require explicit create/resume, show the active ID in capture metadata, and provide `investigation current`. |
| New MCP tools drift from CLI | Make unclassified tools fail the parity test. |
| Optional tools break help or startup | Keep parser/catalog construction dependency-free and initialize connectors lazily. |
| Refactoring the monolithic CLI breaks old scripts | Keep legacy parser forms and add subprocess regression tests before moving handlers. |
| Local deletion removes MCP-created state | Do not expose cleanup until creator provenance is designed and migrated. |

