"""Instructions the MCP server sends every client when it connects.

Clients that hide tool schemas until asked for (deferred tools) still put these in the model's
context, so the investigation workflow and the analysis frameworks are visible even before any
tool is loaded. Every tool named here must exist (tests/test_server_instructions.py).
"""

SERVER_INSTRUCTIONS = """\
CrowdSentinel: threat hunting and incident response over Elasticsearch/OpenSearch, Velociraptor
endpoints, Chainsaw (Sigma over EVTX) and packet captures. If your client offers the
crowdsentinel-investigation skill, load it first. If your client loads tools on demand, load the
tools named below by name.

Every investigation, a quick one included, runs all seven steps with CrowdSentinel's own tools.
A quick hunt runs fewer queries per step, never fewer steps. Skip a step only when this server
does not offer its tools (the Velociraptor tools and correlate_siem_with_endpoint need
VELOCIRAPTOR_API_CONFIG; the ES|QL hunts need Elasticsearch), and say so in the summary.

1. Scope: get_system_status, discover_all_assets, then create_investigation for the case.
2. Detect: suggest_rules_for_data for each index in scope, over the hunt's time window: it
   test-runs every rule that fits the data and lists the ones that fire, with their hits; run those
   with execute_multiple_rules (same window) for their events and IoCs (or
   execute_detection_rule); list_esql_hunts and execute_esql_hunt where a hunt fits the data.
   Rule hits are evidence; rules that stay silent on activity you found are detection gaps.
3. Hunt and analyse: threat_hunt_search or hunt_by_kill_chain_stage; pass raw hits to
   analyze_search_results; decode_command for encoded commands; hunt_adjacent_stages from each
   finding.
4. Endpoint: place_ir_hold on each of the organisation's hosts the investigation finds
   compromised, before collecting its evidence, so the posture toolset changes nothing there;
   then the velociraptor_* tools (or the osquery tools) on the affected hosts; with Velociraptor,
   correlate_siem_with_endpoint; build_unified_timeline to join SIEM and endpoint evidence;
   release_ir_hold once a host's evidence is collected. No velociraptor_* tools: ask whether the
   user has a Velociraptor server, and connect it with connect_velociraptor and the API client
   config they give.
5. Frameworks, from the event data rather than by hand: analyze_search_results on the real hits
   gives the ATT&CK techniques; map_events_to_kill_chain places the events on the kill chain.
   get_kill_chain_overview,
   get_pyramid_of_pain_guide and get_diamond_model_guide are reference guides to each
   framework; generate_investigation_report builds the Pyramid of Pain ranking and the Diamond
   Model from the case's evidence.
6. Enrich: enrich_iocs on the case's public IPs, domains, URLs and hashes (lookup_ioc for one).
   Shodan InternetDB needs no key; VirusTotal, AbuseIPDB and ThreatFox do. When a result says a
   provider was not queried for lack of an API key, ask the user for that key, store it with
   set_threat_intel_key, and enrich again; if they have none, carry on and say which providers
   were not queried.
7. Record and report: add_iocs_to_investigation as you go; finish with
   generate_investigation_report for the case. The final summary must include the ATT&CK mapping,
   the Pyramid of Pain ranking, the Diamond Model, the kill chain (every stage reached, each with
   its evidence and time), a table linking each IoC to its ATT&CK technique, kill-chain stage and
   Pyramid of Pain level, the threat-intel verdicts and the detection gaps.
"""
