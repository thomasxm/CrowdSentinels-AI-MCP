---
name: crowdsentinel-investigation
description: Use when conducting threat hunting or incident response with CrowdSentinel MCP tools. MANDATORY for any investigation involving Elasticsearch, EQL, ES|QL, or detection rules. Enforces proper use of analysis and reporting tools.
---

# CrowdSentinel Investigation Workflow

## When This Skill Applies

Use this skill when:
- Conducting threat hunting on Elasticsearch logs
- Running detection rules (EQL, ES|QL, Lucene)
- Investigating security incidents
- Analyzing Windows/Linux logs for threats
- Presenting investigation findings to user

## The Iron Laws

```
1. EVERY INVESTIGATION ENDS WITH generate_investigation_report — INCLUDING ITS EXECUTIVE SUMMARY
2. NO INVESTIGATION IS COMPLETE WITHOUT ANALYSIS TOOLS
3. NO INVESTIGATION IS COMPLETE UNTIL THE ADJACENCY LOOP IS CLOSED
```

**Law 1 (always report — no exceptions)** — There is no "quick" exemption. EVERY investigation —
even a one-query "quick and sweet" hunt — MUST end with `generate_investigation_report`, which
carries BOTH the **executive summary** (prose) and the structured **report/summary** (aggregated
IoCs, techniques, timeline, severity, recommendations). "Quick" means fewer hunts, NOT skipping
the report. `create_investigation` is *recommended* — especially for multi-query cases, so IoCs
aggregate under one investigation_id — but it is OPTIONAL; the report can be built from analysis
results alone. If you presented findings without the report + executive summary, it is INCOMPLETE.

**Law 2** — If you collected data but didn't run analysis tools, it's INCOMPLETE.

**Law 3** — After `analyze_kill_chain_stage`, it hands you `hunt_previous_stage` /
`hunt_next_stage` queries and hunts return `recommended_followups`. You MUST run
them — via `hunt_adjacent_stages`, the returned queries, or
`get_host_activity_timeline` — until **every adjacent stage is confirmed or
excluded**. `generate_investigation_report` is the *summary of a closed loop*, not
the stop signal. Stopping after one analysis pass is the #1 investigation failure.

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

### Phase 2: Analysis (MANDATORY - DO NOT SKIP)

After EVERY search/hunt query, you MUST analyze the results:

```
┌─────────────────────────────────────────────────────────────────┐
│  AFTER collecting data, you MUST use these analysis tools:      │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  1. analyze_search_results(results, context)                    │
│     → Extracts IoCs, maps MITRE ATT&CK, assesses severity       │
│     → Provides recommended follow-up queries                    │
│                                                                 │
│  2. analyze_kill_chain_stage(iocs, include_hunting_suggestions) │
│     → Positions attack in Cyber Kill Chain                      │
│     → Suggests previous/next stage hunting                      │
│                                                                 │
│  3. map_events_to_kill_chain(events)                           │
│     → Maps event timeline to kill chain stages                  │
│     → Shows attack progression                                  │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### Phase 2.5: Close the Adjacency Loop (DO NOT stop after one pass)

Iron Law 2. Drive the hunt outward from the current stage until adjacent stages
are confirmed or excluded:

| Tool | Use Case |
|------|----------|
| `hunt_adjacent_stages` | Hunt the stages immediately before/after the current one |
| `hunt_by_kill_chain_stage` | Targeted hunt for a specific kill-chain stage |
| `get_host_activity_timeline` | Time-ordered activity for one host |
| `get_kill_chain_overview` | Where each stage stands across the investigation |
| `correlate_by_time` | Co-occurring SIEM+endpoint activity in a window (no VR) |
| `build_unified_timeline` | Merge ES/osquery/Chainsaw/Wireshark into one chronology (no VR) |
| `iterative_hunt`, `get_next_step`, `start_guided_investigation` | Server-driven next-step engine |

**Exit criterion:** each identified stage has its adjacent stages hunted, and
pagination/coverage is complete or explicitly logged as capped.

### Phase 2.6: Endpoint Validation (Velociraptor OR osquery)

Validate SIEM findings against the live host. Use Velociraptor when configured;
otherwise **osquery is the fallback for the same step — do not skip it**.

| Tool | Use Case |
|------|----------|
| `velociraptor_pslist` / `velociraptor_netstat` / `velociraptor_*` | Live forensics (when VR configured) |
| `osquery_processes` | Live process list (join with sockets to pin C2 owners) |
| `osquery_sockets` | Listening/established sockets ⋈ processes |
| `osquery_users` / `osquery_query` | Accounts / ad-hoc SQL over any table |
| `endpoint_to_siem_pivot`, `endpoint_hunt_from_ioc` | Pivot endpoint IoCs back into Elastic (VR) |

**LIVE state ≠ what HAPPENED — collect retrospective execution evidence, not just `pslist`.**
`pslist`/`netstat` only show what is alive RIGHT NOW. An ephemeral or cleaned attack (payloads that
run and exit in seconds; persistence reverted; AV-quarantined binaries) leaves NOTHING in live
state — so a "clean live host" is NOT "nothing happened". For WHAT EXECUTED, hunt the SIEM and
collect VR's forensic artifacts:

| Tool / artifact | What it proves (survives process exit + cleanup) |
|-----------------|--------------------------------------------------|
| Sysmon EID 1 in `winlogbeat-*` (SIEM hunt) | Continuous process-creation record — the primary "what ran" timeline |
| `velociraptor_collect_artifact Windows.Forensics.Amcache` | Program-execution evidence for binaries that ran (incl. deleted) |
| `velociraptor_collect_artifact Windows.Registry.AppCompatCache` (Shimcache) | Executed binaries, even now-removed ones |
| `velociraptor_collect_artifact Windows.Forensics.SRUM` / `Windows.NTFS.MFT` / `Windows.Forensics.Usn` | Resource-usage + file create/delete history |
| `velociraptor_collect_artifact Linux.Events.ProcessExecutions` / hunt `auditbeat-*` | Linux execve history |

NOTE: `Windows.Forensics.Prefetch` is a DEAD END on Windows **Server** — Server does not generate
`.pf` files (verified: even with EnablePrefetcher=3 + SysMain, 0 `.pf`). Use Amcache/Shimcache.

### Phase 2.7: Detection Validation

Confirm your detection content actually catches the activity you found:

| Tool | Use Case |
|------|----------|
| `suggest_rules_for_data` | Which rules apply to the data you hunted |
| `search_rules_by_mitre_attack` | Find rules by technique/tactic |
| `hunt_with_sigma_rules` | Run Sigma rules over EVTX |
| `execute_detection_rule` | Run an EQL/Lucene detection rule |

### Phase 3: Investigation State (RECOMMENDED — especially multi-query)

`create_investigation` is OPTIONAL but recommended, especially when running multiple queries: it
returns an `investigation_id` you thread through the hunt and into the final report so every
IoC/timeline event aggregates under one case (a fuller report). Not required — the report can be
built from analysis results alone — but using it makes Law 1's report richer.

1. `create_investigation(name, description, severity)` - Start tracking
2. `add_iocs_to_investigation(iocs)` - Store discovered IoCs as you find them
3. `get_shared_iocs()` - Retrieve for cross-correlation
4. `get_investigation_summary()` - Check current state

### Phase 3.5: Frameworks (MANDATORY — from the event data, never typed in by hand)

Every investigation, quick or not, maps its evidence with CrowdSentinel's own tools:

```
analyze_search_results(hits, ctx)  # MITRE ATT&CK techniques from the real hits
map_events_to_kill_chain(events)   # kill-chain stage per real event
get_kill_chain_overview()          # reference: the kill-chain stages and what to hunt at each
get_pyramid_of_pain_guide()        # reference: the levels; get_investigation_summary lists IoCs highest-pain first
get_diamond_model_guide()          # reference: the four vertices and how to fill them
generate_investigation_report(investigation_id=...)
                                   # builds pyramid_of_pain + diamond_model from the case's evidence
```

The final summary MUST carry three sections: the ATT&CK mapping (technique IDs from the tools,
not from memory), the Pyramid of Pain ranking, and the Diamond Model.

### Phase 4: Reporting (summary of a CLOSED loop — not the stop signal)

Only after the adjacency loop (Phase 2.5) is closed and the frameworks (Phase 3.5) are mapped, summarize:

```
generate_investigation_report(
    analysis_results=[analysis1, analysis2, ...],
    investigation_context="Description of what was investigated",
    investigation_id="INV-..."   # merges the investigation timeline into the report
)
```

Returns:
- Executive summary
- All discovered IoCs aggregated
- MITRE ATT&CK techniques (tactics resolved from the ATT&CK map, not "Unknown")
- Affected hosts and users (augmented from the timeline)
- Merged chronological timeline
- Severity assessment
- Synthesized recommendations (next hunts when none were supplied)

If the report surfaces a new stage or unhunted adjacency, **go back to Phase 2.5** —
reporting is not a reason to stop hunting.

## Red Flags - STOP If You're Doing This

| If You're Thinking... | You Must... |
|-----------------------|-------------|
| "I'll just summarize the results myself" | Use `analyze_search_results` instead |
| "I can see the IoCs, no need for tools" | Use `analyze_kill_chain_stage` to position them |
| "The user just wants quick results" | Quick != incomplete. Use analysis tools. |
| "This is a simple query, no analysis needed" | ALL queries benefit from analysis tools |
| "I'll present findings now" | Use `generate_investigation_report` first |
| "Quick hunt — I'll skip the report" | Law 1: `generate_investigation_report` (with executive summary + summary) is required for EVERY investigation — no exceptions |
| "This looks like test / simulated activity" | Investigate it as a REAL intrusion until excluded. Recent live-host process chains — downloads, base64→shell, /etc/shadow reads, service/cron/Run-key writes — are in scope, not noise |
| "That new autostart (cron / systemd unit / .bashrc / Run key / scheduled task) is named like a real service — looks legit" | It is PERSISTENCE until proven otherwise. Adversaries deliberately name persistence after legitimate services/daemons to blend in (masquerading, T1036). Judge it by the WRITE TIMESTAMP (created during the suspicious window?) and the CONTENT, not the name. An autostart created mid-intrusion is in scope even if it looks like an OS component |
| "Telemetry shows 0 outbound connections → no C2 / exfil" | Your process/file telemetry may not record network connections at all — "no connection events" ≠ no C2/exfil. Also hunt EGRESS COMMAND LINES (curl / wget / nc / certutil / Invoke-WebRequest to an external, non-RFC1918 host) and any network-category events. An external download/upload command IS the C2/exfil evidence even with no socket event |

## Correct Workflow Example

```python
# Step 1: Hunt for suspicious activity
results = threat_hunt_search(
    index="winlogbeat-*",
    query="event.code:4688 AND winlog.event_data.CommandLine:*powershell*",
    timeframe_minutes=60
)

# Step 2: Analyze results (MANDATORY)
analysis = analyze_search_results(
    search_results=results,
    context="Hunting for suspicious PowerShell execution"
)

# Step 3: Position in kill chain
iocs = [{"type": "process", "value": "powershell.exe"}, ...]
kill_chain = analyze_kill_chain_stage(
    iocs=iocs,
    include_hunting_suggestions=True
)

# Step 4: Follow hunting suggestions from kill chain analysis
# (hunt previous/next stages as recommended)

# Step 5: Generate report before concluding
report = generate_investigation_report(
    analysis_results=[analysis],
    investigation_context="Suspicious PowerShell investigation"
)

# Step 6: Present report to user
```

## Correct Workflow Example (Linux / auditbeat)

Linux hosts ship `auditbeat` (and optionally Linux-Sysmon) — NOT winlogbeat. Hunt
the high-signal Linux index and use osquery for endpoint validation:

```python
# Step 1: Enumerate indices/hosts FIRST, then hunt the richest Linux index.
# Hunt the BEHAVIOUR, not tool names: real malware rarely labels itself in a way you can rely on,
# so grepping for framework strings ("atomic" / "mimikatz" / "metasploit" / bare ATT&CK IDs) often
# matches nothing in a real compromise — a cheap signature pass is fine, but its ABSENCE is not
# "clean". Hunt what an intrusion actually DOES:
results = threat_hunt_search(
    index="auditbeat-*",
    query=('process.name:(curl OR wget) AND process.args:*http* '          # ingress download
           'OR process.args:("/etc/shadow" OR "/etc/passwd") '             # credential access
           'OR process.name:base64 '                                        # decode/obfuscation
           'OR process.args:("/etc/systemd/system" OR "/etc/cron.d") '      # persistence writes
           'OR process.name:(uname OR netstat OR ss) '),                    # recon bursts
    timeframe_minutes=1440
)

# Step 2: Analyze, passing the techniques you INFER FROM THE BEHAVIOUR (download+chmod+exec =
# T1105/T1059.004; /etc/shadow read = T1003.008; service/cron writes = T1543.002/T1053.003).
analysis = analyze_search_results(results, context="suspected intrusion on the live Linux host")
kill_chain = analyze_kill_chain_stage(
    iocs=[{"type": "ip", "value": "203.0.113.5"}],
    techniques=["T1059.004", "T1105", "T1003.008", "T1543.002"]  # weight ATT&CK over the IP->C2 guess
)

# Step 3: Endpoint validation WITHOUT Velociraptor — osquery sockets ⋈ processes
sockets = osquery_sockets()            # listening/established
procs = osquery_processes()            # join on pid to pin the owning process
# Step 4: Close the loop — hunt adjacent stages until confirmed/excluded
adj = hunt_adjacent_stages(current_stage="COMMAND_AND_CONTROL")
timeline = build_unified_timeline()    # no VR required

# Step 5: Report only once the loop is closed
report = generate_investigation_report(
    analysis_results=[analysis], investigation_context="Linux intrusion", investigation_id="INV-..."
)
```

Common Linux fields: `process.name`, `process.args`, `process.executable`,
`user.name`, `auditd.data.*`, `source.ip`/`destination.ip`. (Windows uses
`winlog.event_data.*` / `event.code` — don't carry those over to auditbeat.)

## Anti-Pattern: What Went Wrong Previously

The AI agent ran raw ES|QL queries and manually summarized findings:

```
❌ WRONG WORKFLOW:
   esql_query() → manual summary → present to user

❌ ALSO WRONG (the one-pass trap):
   hunt → analyze → analyze_kill_chain_stage → generate_investigation_report → STOP
   (adjacent stages never hunted; report treated as the finish line)

✅ CORRECT WORKFLOW:
   esql_query() → analyze_search_results() → analyze_kill_chain_stage()
   → hunt_adjacent_stages() (loop until each adjacent stage confirmed/excluded)
   → endpoint validation (osquery/VR) → generate_investigation_report() → present
```

## Tool Quick Reference

| Phase | Tools | Purpose |
|-------|-------|---------|
| Collection | `threat_hunt_search`, `smart_search`, `execute_detection_rule`, `execute_esql_hunt`, `esql_query`, `eql_search` | Gather evidence |
| Analysis | `analyze_search_results`, `analyze_kill_chain_stage` (pass `techniques=[...]` to weight ATT&CK over the IP heuristic), `map_events_to_kill_chain` | Extract intelligence |
| Adjacency hunt | `hunt_adjacent_stages`, `hunt_by_kill_chain_stage`, `get_host_activity_timeline`, `get_kill_chain_overview`, `iterative_hunt`, `get_next_step`, `start_guided_investigation` | Close the loop |
| Correlation / timeline | `correlate_by_time`, `build_unified_timeline` (no VR), `correlate_siem_with_endpoint`, `endpoint_to_siem_pivot`, `endpoint_hunt_from_ioc` (VR) | Cross-source chronology |
| Endpoint validation | `osquery_processes`, `osquery_sockets`, `osquery_users`, `osquery_query`, `velociraptor_*` | Live host forensics |
| Detection validation | `suggest_rules_for_data`, `search_rules_by_mitre_attack`, `hunt_with_sigma_rules`, `execute_detection_rule` | Do rules catch it? |
| Behaviour analytics | `detect_beaconing`, `detect_lateral_movement` | C2 / lateral signal |
| State | `create_investigation`, `add_iocs_to_investigation`, `get_shared_iocs` | Track across queries |
| Reporting | `generate_investigation_report` | Summarize a closed loop |

## Verification Checklist

Before presenting findings, verify:

- [ ] Enumerated indices/hosts up front, hunted the high-signal index (auditbeat on Linux)
- [ ] Used `analyze_search_results` on query results
- [ ] Used `analyze_kill_chain_stage` on extracted IoCs (passed `techniques=[...]` when known)
- [ ] MITRE ATT&CK techniques identified with `analyze_search_results` on real hits (not typed in by hand)
- [ ] Kill chain position determined
- [ ] IoCs ranked by the Pyramid of Pain and the Diamond Model filled (Phase 3.5); both in the final summary
- [ ] **Adjacent stages hunted until confirmed or excluded (loop closed)**
- [ ] Endpoint validated on the live host (osquery or Velociraptor)
- [ ] Detection content validated (rules catch the activity)
- [ ] `generate_investigation_report` called — ALWAYS, with BOTH its executive summary AND the report/summary (Law 1)
- [ ] (Optional) `create_investigation` used for multi-query cases so IoCs aggregate under one id
- [ ] Recommendations included in response
