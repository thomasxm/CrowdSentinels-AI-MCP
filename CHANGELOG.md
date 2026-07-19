# Changelog

## [0.6.0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.6..v0.6.0) - 2026-07-19

### ⛰️  Features

- **(attack)** resolve all ATT&CK technique tactics from the full catalog - ([9e554e9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9e554e9b5510cc6e15dcf93c1c7350b9a1d37d8b)) - @medjedtxm
- **(auth)** multi-profile auth storage with legacy migration - ([4660118](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4660118cb043a7e9eff2b4b7038de3828ebe6687)) - @Your Name
- **(auth)** PKCE OAuth helpers for OpenAI subscription auth - ([d1cc1eb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d1cc1ebf35440a47fa9380ba8cbd2222854f4053)) - @Your Name
- **(auth)** lazy OAuth token refresh with file locking - ([d4c9e81](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d4c9e816bd279db0540bf8f7cd1c4b64e19676db)) - @Your Name
- **(auth)** OpenAI subscription login via PKCE + profile-based provider resolution - ([c8dd9a0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c8dd9a02d57d909d255f0380c169adfef3326224)) - @Your Name
- **(correlate)** hash/scheduled-task/user cross-correlation + os_type (Phase 3) - ([1f25164](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1f251643d3b5c5ae202e2c6611355a3939cbc511)) - @medjedtxm
- **(detection)** Linux auditd ECS rule pack + fix report/schema/VR reds - ([22093b0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/22093b09c5f8d6919d523b5ae31be24e66f52106)) - @medjedtxm
- **(endpoint-forensics)** close post-live-range gaps in tools, skill prompts - ([98602a5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98602a594758cd6c78e23e1354e134b5eb31584f)) - @medjedtxm
- **(export)** STIX ATT&CK techniques + kill-chain, MISP source tags (Phase 6) - ([06f2594](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/06f2594564c9885363a0442207ef43672f87fd8d)) - @medjedtxm
- **(hunt)** retain event.code in sample_events projection (Phase 1 C) - ([8bb1aa0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8bb1aa0e66dc38c88bea009287fae3c348171699)) - @medjedtxm
- **(investigation)** mandatory report+exec-summary, full-IoC aggregation, behaviour-based hunts - ([c7e633f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c7e633fc7109e3700ad04e2d929197b5315c189a)) - @medjedtxm
- **(ioc)** authoritative ATT&CK + kill-chain mapping layer (Phase 0) - ([0d044ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0d044ea14fea2f367478014f808ba43fe56272af)) - @medjedtxm
- **(ioc)** extraction normalisation — flat-key analyse + message mining (Phase 1 A/B) - ([a752305](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a75230565bf9e0bf64fa8f81de44e7a97bb088dc)) - @medjedtxm
- **(ioc)** decode encoded commands to recover hidden IoCs (DIY core + optional chepy) - ([ede339a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ede339a7773ce0930dae1b75f4dd0c279bce59f0)) - @medjedtxm
- **(mcp)** version-aware ES|QL feature gating + resilient execution - ([1d7795a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d7795a40511df1e1f00138b6c83a409579beef2)) - @medjedtxm
- **(mcp-http)** audit-log every HTTP exchange at the transport layer - ([87b2e71](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/87b2e7133b9f7249367e550d32561e301b5a715b)) - @medjedtxm
- **(osquery)** optional osquery side tool with allowlist SQL validator (Phase 5) - ([46f3ca7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/46f3ca7a7e5c4492c3c1a2ebc8431c4904ace437)) - @medjedtxm
- **(pivot)** bidirectional Elastic<->endpoint loop (Phase 4) - ([ac48f1f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ac48f1f2517912b11cc3ce9a411a5132625683a4)) - @medjedtxm
- **(schemas)** data-driven, scalable schema layer with a variety library - ([7312e59](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7312e59b202755a63959d8774c093b90df3d137e)) - @medjedtxm
- **(setup)** --full flag installs all optional extras (production-ready server) - ([0cd4a5a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0cd4a5ad136f1eb3d6676692f3c6ed0ea87b9e4d)) - @medjedtxm
- **(velociraptor)** add list_clients fleet-discovery tool - ([d96fb03](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d96fb0354f553e5a970db533f2f730158f920de8)) - @medjedtxm
- **(velociraptor)** name_filter on bulk artefacts to reach a specific row - ([a98cab0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a98cab00097436cb9cc8f74353f162b39eda8be9)) - @medjedtxm
- **(vr)** endpoint artefact coverage, VR timeline, collection timeout (Phase 2) - ([0b4bace](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0b4bace49e0988a264d5c86cf61b3bb1cc71c6f8)) - @medjedtxm
- threat intelligence enrichment, STIX 2.1 export, and related IoCs - ([e78b9b9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e78b9b9b3c8786ea4d784ab37022652b42f3e688)) - @Your Name
- MISP integration — offline event export and live push - ([4ef6676](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4ef667662e12782e82b495fe69469fdefbd5b135)) - @Your Name
- system test harness with FastMCP Client, live ES, and Shodan - ([abeca29](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/abeca29c415008fa6ed608c7de361fe9ea9c3dfc)) - @medjedtxm
- harness module with docs, helpers, and pytest markers - ([a650a82](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a650a82fc271802150dba1068f275089cd378008)) - @medjedtxm
- add CodeQL and Nuclei DAST as non-blocking CI jobs - ([3f23ce4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3f23ce4e312031292375cc0c8b9cd476252a3abe)) - @medjed
- add shellcheck, actionlint, yamllint, pip-audit pre-commit hooks - ([e414cfb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e414cfbd8ad203b298449cf4d36f6c537e1a5d6d)) - @medjed
- integrate Velociraptor endpoint forensics into CrowdSentinel MCP server - ([9a7d767](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a7d767524cc24c183b7a64014d2f70b0026c0a6)) - @medjedtxm
- add DFIR knowledge resources and MCPBridge resource reading - ([b438595](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b438595e9e880dea669c5476c704756415dfe756)) - @medjedtxm
- add connector status doctor - ([d27efb5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d27efb5b68d7f9f033b042cfcb336ebbbb0c245c)) - @medjedtxm

### 🐛 Bug Fixes

- **(asset-discovery)** keep .ds-* data stream backing indices - ([1dffbb5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1dffbb55091bf910493b059994f76839b1ef869b)) - @medjedtxm
- **(auth)** address code review findings - ([43eb043](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/43eb0436a4c7ce4885ef2ca9b9c5808f55ef0105)) - @Your Name
- **(auth)** address 3 critical security findings from PR #2 review - ([456a033](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/456a033faaf937e3e0e95de7c291847b85a072e4)) - @Your Name
- **(capture)** de-noise signature-less VR bulk artifacts (shimcache flood) - ([cf711ed](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cf711ed0302ab1d76f45eb81da738e048f81d5eb)) - @medjedtxm
- **(chainsaw)** resolve relative sigma_rules_path/mapping against data roots - ([5643623](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5643623f631bcae5295dc9ca82ab5069174642da)) - @medjedtxm
- **(cli)** analyse no longer requires a live Elasticsearch on piped stdin - ([9db0158](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9db01583a74ce7dd6fede11e59315e863a24540b)) - @medjedtxm
- **(correlate)** resolve adversarial-review findings on the Linux path (Phase 3) - ([8f21f68](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8f21f680d19b31bc23eeb186f41d8d21cb72a248)) - @medjedtxm
- **(deobf)** add imghdr backport so chepy works on Python 3.13 - ([0db08ab](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0db08ab34a1b1d8150e91120541151c1a274046d)) - @medjedtxm
- **(deobfuscate)** correct chepy integration — chepy has no magic(), use base decoders - ([ed7c08b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ed7c08bb9c68430a2140e8290ae40559d72b6914)) - @medjedtxm
- **(deobfuscate)** close 5 Codex-review findings on encoded-IoC recovery - ([68fc5e3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/68fc5e3e3aedcd66aa0d58319dbb75a4ecf52c56)) - @medjedtxm
- **(deobfuscate)** drop chepy — implement base32/45/36 in stdlib (kills pgpy landmine) - ([d3eca52](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d3eca52139ed5c1d7fa99574da6885c75ae63976)) - @medjedtxm
- **(doctor)** load dotenv and use non-mutating storage probe - ([326830f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/326830f0e02d74a91b9e82a3d6b72acde330eadb)) - @medjedtxm
- **(esql)** repair string-corrupting comment stripper + gate ':' and STATS..WHERE - ([1d3a5e6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d3a5e67a70e62d9728d00367e5d1e8c28ea1285)) - @medjedtxm
- **(esql/eql)** translate winlogbeat value semantics to stop silent false-negatives - ([0cab2f4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0cab2f4bf11fb34f752afdde7812896dfef788af)) - @medjedtxm
- **(esql/eql)** population-aware field substitution (real OBS14 fix, live-verified) - ([8d3afa6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8d3afa616399df663d0e015f36ed6333295c6a9d)) - @medjedtxm
- **(export)** harden STIX ATT&CK embedding per review (Phase 6) - ([1d0e98c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d0e98cd329e35f4ff7e387f60ae587b6bb98868)) - @medjedtxm
- **(extract)** pull C2 IPs/URLs embedded in command/message/script text - ([7e9aa1a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7e9aa1af42b8870d452cdd762dd3f9c253c96bed)) - @medjedtxm
- **(extract)** don't location-denoise live pslist/netstat VR rows - ([8731626](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/87316263a96638e45d4650f0c83b9e16605ddd2f)) - @medjedtxm
- **(extract)** live pslist/netstat rows skip signature de-noise too (live-verified) - ([3e6ebeb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3e6ebebc962dae19439db1231df4aadfaa2e94ce)) - @medjedtxm
- **(hunt)** count-only kill-chain stage helper + escape Lucene wmi query - ([44a4523](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/44a452358f2b44eec593f38bc2b0fb7c22b4b9ff)) - @medjedtxm
- **(hunt)** hunt_for_ioc(ip) no longer 400s on ip-typed fields - ([6fb38ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6fb38eacfbf2ed735ef4e20b59d628499382ece1)) - @medjedtxm
- **(hunt)** analyze_process_creation sees Linux process creation + summarizes - ([21b55ab](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/21b55ab95c2792479ac71b2829c192554983afd2)) - @medjedtxm
- **(hunt)** get_host_activity_timeline summarizes instead of dumping raw docs - ([076e1d1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/076e1d15f704b0c10e0b0930311d720617031fa1)) - @medjedtxm
- **(hunt)** hunt_by_timeframe process/command patterns match Linux, not just Windows - ([ec3ece0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ec3ece0bd111c11b1d12514c13f8bfca2c9d2f16)) - @medjedtxm
- **(hunt)** hunt_by_timeframe summarizes instead of hard-truncating (OBS27) - ([b2b8a5e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b2b8a5e1cbc5c13f62bcde7a47ed8d9be83a8f6f)) - @medjedtxm
- **(hunt)** population-aware schema for hunt_suspicious_process_activity (OBS26) - ([8ad864c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8ad864c99b2ee43c8b0cd86439263471dc432473)) - @medjedtxm
- **(hunting)** ECS keyword fields have no .keyword subfield — root cause of quick_triage false-CLEAR - ([56f8cde](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/56f8cde71bc18e0b0726e5a3bd3e44d02a894a90)) - @medjedtxm
- **(ioc)** tolerate condensed hunt schema in report + widen hunt coverage - ([5c79498](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5c79498e1a71363b7ae9cff094ba3a1bba05b9a3)) - @medjedtxm
- **(ioc)** address review — clamp agg_bucket_size, timezone-aware datetimes - ([447fcbb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/447fcbba32d862bbaa479559f41b0c86505ae2a6)) - @medjedtxm
- **(ioc)** decode the `message` field too — hunt-output path left iocs_found empty - ([2067a41](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2067a41cf44a60d0b96f74d2fa905490f48fad6e)) - @medjedtxm
- **(kill-chain)** map_events_to_kill_chain handles flat/leaf events + message content - ([08af9ae](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/08af9aeba9a214119420f0d24cb6da720ca0131f)) - @medjedtxm
- **(linux)** Linux kill-chain hunt queries + auditd schema + nested-hit parsing - ([79829d1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/79829d1904e98e0d9e05558ff55f8afe42b6a895)) - @medjedtxm
- **(mcp)** IR-surfaced gaps — autoruns IoCs, suggest_rules platform, behaviour-based + cross-schema hunting - ([b4ad371](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b4ad3712cb3f37e01eac33861d0faf1f2f324499)) - @medjedtxm
- **(mcp)** surface data streams in ES|QL discovery + label osquery execution host - ([7a903b0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7a903b0ef0c47f90a93d062a7f0b41b599641cd9)) - @medjedtxm
- **(mcp)** PR-A quick wins — rule noise + suggest cap + data-stream metadata - ([585ebfd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/585ebfddf2a33b346e2c4763e7a8e6013f5e0595)) - @medjedtxm
- **(mcp)** PR-B — stop polluting the IoC store (extractor, osquery gate, report de-noise) - ([d66444e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d66444e9e0b48215fce476d7870755cf01e0ae5d)) - @medjedtxm
- **(mcp)** hunt store-capture + Linux ATT&CK mapping + pslist de-noise - ([9255121](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9255121b65c53bbffdace370cada02fbbe320f72)) - @medjedtxm
- **(mcp)** CIDR-sanitize ip-field wildcards + coverage-preserving execute_multiple_rules - ([ef35580](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ef35580ebb09a2c15341eb36ddfdba3b99ad20e1)) - @medjedtxm
- **(mcp)** repair 4 Codex-found endpoint/capture defects - ([ca6d64d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ca6d64de576fc383ea09130830a1aa8ee68fa9ef)) - @medjedtxm
- **(mcp-http)** validate Origin header and report our own version - ([a9b232b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a9b232b3ed0e4e5d896433755fb741b05b0258ce)) - @medjedtxm
- **(misp)** export_to_misp emits real MISP JSON, not MISPAttribute reprs - ([6f541b4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6f541b41a619d11d4f8e82a8dc745ace1b58eef9)) - @medjedtxm
- **(misp)** export_to_misp drops benign IoCs + source scoping (OBS19b) - ([aa46f2d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aa46f2d29d854bd788964dfdddb3f8eb3a4d24ae)) - @medjedtxm
- **(obs)** trace surfaces truncation + ES|QL trims rows instead of string-truncating - ([e20d429](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e20d429bfc62d3d6d83e560b85ad43890dfcecde)) - @medjedtxm
- **(obs+rules)** lean ES|QL sample_results trims not string-truncates; remind on missing rule dirs - ([4937cf9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4937cf9632e5145f497b650dd39a27222b72ab8a)) - @medjedtxm
- **(osquery)** close comma-join allowlist bypass in the SQL validator (Phase 5) - ([389621e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/389621ef8f80d5b81845ce1d8d55aa69e00eb0a7)) - @medjedtxm
- **(osquery)** [**breaking**] replace regex SQL validator with sqlglot parser — closes CRITICAL bypasses - ([b1aeca8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b1aeca8792b5a63be0901453eeccc43a96b74e2e)) - @medjedtxm
- **(osquery)** don't advertise unimplemented Fleet mode + wire manifest.host gate - ([9d340b1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9d340b187a845e2cde22d76bb9f8c1fd0cdce31c)) - @medjedtxm
- **(pivot)** resolve adversarial-review findings — CRITICAL source-merge bug (Phase 4) - ([aad7a59](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aad7a59b1e603395a02d0f4ab29df58c624f88bb)) - @medjedtxm
- **(report)** cap benign VR flood in the investigation-report timeline (OBS21) - ([1a0d889](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1a0d889bc2d00a08d4423e7162c6860992d6f080)) - @medjedtxm
- **(report)** guard severity access on non-model timeline events (OBS21 follow-up) - ([b202112](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b20211204a4604c4f54d6ed684e751a23ab59561)) - @medjedtxm
- **(report)** keep investigation report JSON valid under size cap + de-noise VR timeline - ([d21b7e1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d21b7e123b1486e568b05ef27ea6d27d3be00233)) - @medjedtxm
- **(response)** stop blanking non-ES tool rows in the size summarizer - ([bd5daab](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bd5daab9e7bc3cb109c5816ee13dd3e49ba23c01)) - @medjedtxm
- **(review)** harden audit middleware and isolate live-tier environments - ([e480c04](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e480c048ccdebd81af75f8d0418e6d8aba10d9d9)) - @medjedtxm
- **(rules)** execute_multiple_rules reads Lucene "response"-nested hits - ([f2c56ec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f2c56ec42b81916d17f2a4cffafc1a49ac96b537)) - @medjedtxm
- **(rules)** repair 642 broken EQL detection rules - ([b5d6217](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b5d62171e420847e8d261b59cc0d20c2a487c9d7)) - @medjedtxm
- **(rules)** gate COMPLETION/INLINE ES|QL + retry ES transport + repair macOS rule - ([369ef78](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/369ef784b436d338ee7a173b38be37e027731001)) - @medjedtxm
- **(rules)** repair 6 EQL regex rules broken by PCRE->Lucene RegExp mismatch - ([4c98a3d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4c98a3d60f080081b155bb774818fe3c82d35fd8)) - @medjedtxm
- **(rules)** validate_rule_for_data checks the rule's queried fields are populated - ([270e0b4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/270e0b4f31d73ff7bd7944621f99256d6c4b2d6d)) - @medjedtxm
- **(rules)** skip rules with a leaked Sigma-converter repr at load time (OBS12) - ([797abd6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/797abd6f117bb4fbcc851d623844f7f5aefc0d14)) - @medjedtxm
- **(rules)** collapse the 37 repr-leak skips into one summary log line - ([faeecca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/faeeccaeac95dea6b38186205142eaff2e75b5fb)) - @medjedtxm
- **(schema)** ECS matches events by event.type, not event.action (OBS26 part 2) - ([8266d7c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8266d7cfb120900e3cde8559605313b6db6570fe)) - @medjedtxm
- **(schema)** detect ECS-normalised winlogbeat instead of crying message-only - ([bd7d5ba](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bd7d5baf854de7fd7c2f8dd2c7a7061c9e7a4b06)) - @medjedtxm
- **(security)** sanitise percent-decoded request paths in audit logs - ([5c4c2a9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5c4c2a92ab263ba33cc3462c38dde2e68b109e77)) - @medjedtxm
- **(setup)** deterministic on a fresh machine — optional tools/dirs never abort - ([edb6ffc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/edb6ffc8f3f2f9d98cf617c6fbc74c820e977611)) - @medjedtxm
- **(setup)** fetch detection rules before deps so fresh-clone `uv sync` succeeds - ([bb4479f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bb4479fa8948912694ace9b46d7bf6cd039b02e0)) - @medjedtxm
- **(state)** get_shared_iocs(active_only) scopes to THE active investigation - ([d53c12f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d53c12f10c75e6378086f159004e9b7addc9429f)) - @medjedtxm
- **(storage)** use timezone-aware UTC datetimes, drop deprecated utcnow() - ([740a7ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/740a7acae2e12600e6e4a257dc14ab363484f110)) - @medjedtxm
- **(timeline)** describe ECS/auditbeat events instead of "unknown on unknown" - ([6252baa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6252baa7ba6bc3e2de630c22dbf7adcf3dfd8fe1)) - @medjedtxm
- **(timeline)** de-noise benign VR flood in build_unified_timeline (OBS17) - ([1239ae9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1239ae9842b8112f17377c17958864106be638cc)) - @medjedtxm
- **(timeline)** threat_hunt_search feeds FULL docs to timeline extraction (A4 gap) - ([bb17a6c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bb17a6c6bd1b566bf3e3ea3920deab1026ac09b9)) - @medjedtxm
- **(triage)** compact quick_triage top_events so the report fits the response cap - ([6f9b6c8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6f9b6c801924fd425a9776cb1e4fc3dce46e03e0)) - @medjedtxm
- **(velociraptor)** amcache projects real artifact columns, not nulls - ([f9dedc7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f9dedc795e60831904990741357bc09c0e8e6df9)) - @medjedtxm
- **(velociraptor)** evtx IdRegex was ignored — send the artifact's real IDRegex param - ([24791f5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/24791f55bc3c9af1e7d41347266487463f1847d3)) - @medjedtxm
- **(velociraptor)** accept real-world globs in artifact parameters - ([0ee08e1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0ee08e16b1d43ee459639c0022355fc186ee1a81)) - @medjedtxm
- **(velociraptor)** stop silently truncating Linux netstat/pslist - ([d60d0c9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d60d0c9ac85261636e8e359fa41d0c723b1fe3f7)) - @medjedtxm
- **(velociraptor)** split params on key= boundary so apostrophes don't swallow following params - ([aeb01f8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aeb01f8dbd750fca6c1573134ff4bdddd4b010ed)) - @medjedtxm
- **(wireshark)** repair decode_traffic — build a tshark command list - ([624b8ef](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/624b8ef22217901e9b38193e21a5290e089bb3fe)) - @medjedtxm
- embed demo video as playable mp4 in README - ([55e1052](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/55e10523ec79df139fc210ecc73bce891a0332e5)) - @Your Name
- restore clickable thumbnail for demo video - ([6d289f2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6d289f26a3bc42c9f13becc52d2602d8967f0f58)) - @Your Name
- address code review findings on threat intel PR - ([92bda9d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/92bda9db9796f3b538b019c3aae71b83c898608c)) - @Your Name
- improve Nuclei template accuracy from code review feedback - ([117b131](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/117b13151087ccfc64b8ff0ef4de0018a04fe012)) - @medjed
- persist active investigation to disk for cross-client IoC sharing - ([31dda7f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/31dda7fbf9d24f6b7fe639fe3d660e4720d0ce22)) - @medjedtxm
- unify investigation state singleton and wire SIEM auto-capture - ([0782b63](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0782b631c9d01bf7a790fe4f793416f320c4742f)) - @medjedtxm
- address code review findings — VQL injection, API contract, timeline, private API - ([c404dd0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c404dd01d5147592f09ca04e23f035aea18d05b4)) - @medjedtxm
- Windows netstat artifact split, missing filter, hostname regex escaping - ([68d8eb5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/68d8eb5c139322addb42a55dd2566902fbc61654)) - @medjed
- close 4 false-negatives from the Codex review of PR #12 - ([0075847](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/00758475c6a4a7396b1e579abe4f4fb686a6d523)) - @medjedtxm
- close 4 P2 false-negatives from the Codex re-review of PR #12 - ([ffa7835](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ffa7835c99a9d7e5376b27fd2765c068a0278caa)) - @medjedtxm

### 📚 Documentation

- **(investigation)** collect retrospective execution evidence, not just live state - ([4aca8a4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4aca8a4c0caa9e853c5fd5f76ac53ab22aa1a51f)) - @medjedtxm
- **(readme)** add cyber range section with v1 topology + v2 enterprise AD roadmap - ([c5c253f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c5c253f7b73034b99caaadf9511f33a1d880f8b2)) - @medjedtxm
- **(readme)** add Falco, DefectDojo, Grafana to v2 range architecture - ([4f4f80a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f4f80abd2c5ecfa6082662f39b5e2afaa2a9af1)) - @medjedtxm
- **(readme)** replace Carbon Black with Wazuh on the EDR roadmap - ([c09648c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c09648c1eea0cedaa2fa954d37c7cefa4cfb0bca)) - @medjedtxm
- update CHANGELOG.md for v0.5.6 - ([56f73ee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/56f73ee18bc9915b58eeefa7c54bb863f2ce09a9)) - @github-actions[bot]
- manual testing guide for auth system - ([e6a5d0c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e6a5d0ceca286c7ac15e579ef22f9b41f51b108c)) - @Your Name
- add Velociraptor improvement plans and update README - ([aefa06f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aefa06f7b70f7a32019065873356582a2e7a5d4b)) - @medjedtxm
- add crowdsentinel-range companion project plan - ([03619ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/03619ac78a2415e5377da10eb3b097ff41c5f992)) - @medjedtxm
- generalise investigation skill hunt guidance + 2 anti-patterns - ([afd04ee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/afd04eed2343fc77e1c5d4d9dccf5fe37368f48e)) - @medjedtxm
- design CLI MCP parity expansion - ([c981d07](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c981d07db3e72ec28c1be6d847c907a0eb3e1cca)) - @medjedtxm
- plan — deobfuscate encoded commands to recover hidden IoCs (DIY + optional chepy) - ([d0c3f54](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d0c3f54129cd01f7b27be283f6b17ca2d73fdce8)) - @medjedtxm
- refresh README/ARCHITECTURE to the current 139-tool surface - ([58f81eb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/58f81ebc889462f996373d4e2fab4cb5aae56ada)) - @medjedtxm
- update CHANGELOG.md for v0.6.0 - ([598dafe](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/598dafe7de530df556ad8b5be4ff6905899a71ea)) - @github-actions[bot]

### ⚡ Performance

- **(correlate)** collect pslist/netstat/amcache once, not per IoC - ([d82c980](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d82c98066de3f746ae5e57b89c39fe24e1dc0c46)) - @medjedtxm

### 🎨 Styling

- **(deobfuscate)** ASCII recipe separator (base64->utf-16le) for log/JSON portability - ([1678a95](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1678a957b7161ac618a2c8972ac1514806618c93)) - @medjedtxm
- apply ruff format and trailing-whitespace fixes across codebase - ([e74799a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e74799a69b7a8d1791e3f64fd35a5dc0e0f0be37)) - @Your Name

### 🧪 Testing

- **(auth)** comprehensive integration and edge case tests - ([1b59544](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1b595449cd3e172955178e51fd878d12813fb329)) - @Your Name
- **(ioc)** authoritative MITRE ATT&CK validation + final-acceptance harness - ([c49cc27](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c49cc277a49d298e129b4056f58e8fdff6a86b10)) - @medjedtxm
- add MCP tool-layer tests for ThreatIntelTools - ([be0a2e4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/be0a2e48b38cbb789d10b4e841b5777db76f009c)) - @Your Name
- add Velociraptor integration tests - ([14d4f1b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/14d4f1b73f790153e2f980a72c7831b1b11fb479)) - @medjedtxm
- bottom-up tiered test suite with live integration/API/E2E tiers - ([9e22406](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9e22406a041a337e4967034a89fa9ebcba0fe64e)) - @medjedtxm

### ⚙️ Miscellaneous Tasks

- **(lock)** reconcile uv.lock with the deobf/chepy extra - ([a86b78f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a86b78f6add16a65eeab3fd31335ff96ddbb7a81)) - @medjedtxm
- **(patches)** vendor durable patch for 4 ES|QL hunting query fixes - ([cc5dc8e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc5dc8e18cbee93682898e51a8dfe5b05dbae067)) - @medjedtxm
- **(publish-mcp)** bump mcp-publisher v1.5.0 -> v1.8.0 - ([26c3367](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/26c3367aa45c8d11999d76827a36162fdec7c757)) - @medjedtxm
- **(release)** bump to 0.6.0 and refresh MCP registry description - ([2e082f6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2e082f698c50aeaaee98379011c89e9c4520c9cd)) - @medjedtxm
- **(setup)** install crowdsentinel-investigation skill + clear pre-existing shellcheck debt - ([150024c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/150024ca405af00cc8dfa06f5d8cb9d819830410)) - @medjedtxm
- gitignore docs/plans and remove from tracking - ([5d45caf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5d45caf87b182b1fe13653caba8d91c16c04882b)) - @Your Name
- add pre-commit hooks with ruff, bandit, and detect-secrets - ([612ddec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/612ddec714ed3f7485ab3d153cd8794cde65113d)) - @Your Name
- ignore local artifacts + sync range plan (codex review) - ([7590d30](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7590d3045935aa2dc60d29d61a5f8c943269c8a6)) - @medjedtxm
- skip CodeQL on the private mirror - ([ba42a7d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ba42a7d6da8a1226be74537aacb3bd24f9a2cefa)) - @medjedtxm

### Merge

- MCP stress-test fixes into report-truncation branch - ([de86629](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/de86629562372f2d1c165c88f780bb31508acc57)) - @medjedtxm
- bring report-truncation branch (de86629) into the fix worktree branch - ([684b53e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/684b53ec6101e062184baf514a5dffc1f223fd69)) - @medjedtxm

## [0.5.6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.5..v0.5.6) - 2026-03-15

### 🐛 Bug Fixes

- always refresh Codex token and auto-login on first use - ([e839c28](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e839c28cc28b4bb0fae3c956cbc2fbd86f9267fa)) - @Your Name

### 📚 Documentation

- update CHANGELOG.md for v0.5.5 - ([a753d3d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a753d3d3180748a378f8f6db0c7dbdad7734ceec)) - @github-actions[bot]

### Release

- update version to 0.5.6 - ([7abad0e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7abad0e7be670c1845e4f961f47cfeb1d3f81383)) - @Your Name

## [0.5.5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.4..v0.5.5) - 2026-03-15

### 🐛 Bug Fixes

- make frequently-failed tool params optional with guards - ([305f5ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/305f5ea13c111dff69139cdb2363ea4e737d2350)) - @Your Name

### 📚 Documentation

- update CHANGELOG.md for v0.5.4 - ([4fe3393](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4fe3393a1f0f90f86451df9427a2f025c922749d)) - @github-actions[bot]

### Release

- update version to 0.5.5 - ([23f3ab1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/23f3ab1b8c2ac35e1c5891b9101aec35c8801fa8)) - @Your Name

## [0.5.4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.3..v0.5.4) - 2026-03-15

### 🐛 Bug Fixes

- extract results from last tool output when max_steps reached - ([a37902c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a37902cbfe6ae0449bdfa927142afec4d41ee56c)) - @Your Name

### 📚 Documentation

- update CHANGELOG.md for v0.5.3 - ([efc3700](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/efc37003c724732f252c605ea676bb966968671c)) - @github-actions[bot]

### Release

- update version to 0.5.4 - ([8e45a54](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8e45a542b9a4a4c5cf275b0b77bc4e9cf0820660)) - @Your Name

## [0.5.3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.2..v0.5.3) - 2026-03-15

### ⛰️  Features

- add CHANGELOG auto-generation and 43 CLI integration tests - ([cbff596](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cbff5967105e429e5d75b6490c5bcfb7ff0bb26a)) - @Your Name

### 🐛 Bug Fixes

- sort imports in CLI test files - ([61e14e3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/61e14e3069e50972fd308a4f1fa8c740e4ab099f)) - @Your Name
- CLI subprocess tests use sys.argv injection for CI compatibility - ([4174e7a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4174e7a6f9f8a703918423aded5e64b60e3e0f7d)) - @Your Name
- skip analyse CLI tests when no Elasticsearch available - ([ebd7de3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ebd7de37fa78ec625b1a7f950a03f130f2975bf9)) - @Your Name

### 📚 Documentation

- add development/security testing disclaimer to README - ([3656978](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/36569781b45783ed16e9f4353a72c62072b1ee18)) - @Your Name

### ⚙️ Miscellaneous Tasks

- add linting and type checking to CI pipeline - ([16bcf1d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/16bcf1da75c8f07ca7976f34dcb77f78079fdfc4)) - @Your Name
- add ruff linting, fix undefined ChainsawClient, auto-format codebase - ([eb78777](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/eb787771fbda00ebdd61f135386a49bf2229cb46)) - @Your Name

### Release

- update version to 0.5.3 - ([ccd511c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ccd511ce72347289c0d25982812dab16c7f9ff47)) - @Your Name

## [0.5.2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.1..v0.5.2) - 2026-03-15

### ⛰️  Features

- resolve relative EVTX paths and download EVTX samples in setup - ([7a1dd22](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7a1dd22bd501325fb725771c0ed569682fe1e4c2)) - @Your Name

### Release

- update version to 0.5.2 - ([3911b84](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3911b8430f596865607b8cb27bf838caef0dc201)) - @Your Name

## [0.5.1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.5.0..v0.5.1) - 2026-03-15

### ⛰️  Features

- add --limit flag to chainsaw hunt and update README with agent docs - ([7d94c0d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7d94c0d1200b6f6840edbf36739c54a67d705284)) - @Your Name

### 📚 Documentation

- add agent mode, auth, and pipeline examples to README - ([2525615](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/252561554e6d05e080df46af81aec016d3840b13)) - @Your Name

### Release

- update version to 0.5.1 - ([9a2d81e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a2d81ed5cd6e6f526cd0aca96e267772c66ee0b)) - @Your Name

## [0.5.0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.9..v0.5.0) - 2026-03-15

### 🐛 Bug Fixes

- generate_iocs confidence type mismatch and threat_hunt_search None rejection - ([f6a3f35](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f6a3f35b29faded56cf4d3b4ef7aa678a67088cb)) - @Your Name

### Release

- update version to 0.5.0 - ([0665b40](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0665b40fc9e6a8b1805d9160fda09b509059ab82)) - @Your Name

## [0.4.9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.8..v0.4.9) - 2026-03-15

### 🐛 Bug Fixes

- add schema descriptions for iocs, search_results, events parameters - ([16c6890](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/16c689078ba572ec95de9d79743c1dae50491640)) - @Your Name

### Release

- update version to 0.4.9 - ([05f7d57](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/05f7d572a65c6ff95ebc9d023594f1a17d88869d)) - @Your Name

## [0.4.8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.7..v0.4.8) - 2026-03-15

### 🐛 Bug Fixes

- add missing import in _hunt_stage helper - ([6c4cc5f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6c4cc5f17f536db50df38baf2c3db821bf0d9bfd)) - @Your Name

### Release

- update version to 0.4.8 - ([1ca9706](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1ca970698f529f60499b6a5d9c18cb7f1c8ed013)) - @Your Name

## [0.4.7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.6..v0.4.7) - 2026-03-15

### 🐛 Bug Fixes

- eliminate all MCP tool-to-tool wrapper calls with direct client methods - ([519e8bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/519e8bb397e10b07d66f3aea376c105fc3345e8c)) - @Your Name

### Release

- update version to 0.4.7 - ([25cc8b2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/25cc8b24e8e17f26913bed9ec6c7b3adacf2b414)) - @Your Name

## [0.4.6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.5..v0.4.6) - 2026-03-15

### ⛰️  Features

- Anthropic OAuth support with beta headers - ([b622c94](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b622c949eb026a4fa29c0ce1ec9a055c9bd2d043)) - @Your Name

### 🐛 Bug Fixes

- hunt_adjacent_stages calls client method directly instead of MCP wrapper - ([c0d4f46](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c0d4f46161c576f954fef87c9d4f0eaa2a60172d)) - @Your Name

### Release

- update version to 0.4.6 - ([f458f17](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f458f17bc9ba08e21a968110a3d53b4431ecf1e8)) - @Your Name

## [0.4.5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.4..v0.4.5) - 2026-03-15

### 🐛 Bug Fixes

- CodexProvider streaming with correct model and API format - ([1fa7c61](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1fa7c617bcf434c7cbc0bcbf970f883bc5f9a9c5)) - @Your Name

### Release

- update version to 0.4.5 - ([b855ca6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b855ca6b50ce209b37beb457ba570da5147c2960)) - @Your Name

## [0.4.4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.3..v0.4.4) - 2026-03-15

### ⛰️  Features

- add CodexProvider for ChatGPT subscription OAuth tokens - ([0209e75](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0209e75252e7495bdad6e9ac7c0238d804b3817f)) - @Your Name

### Release

- update version to 0.4.4 - ([9c5bc9a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9c5bc9a72155d678b423778e3c8f7a33a5aa96b4)) - @Your Name

## [0.4.3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.2..v0.4.3) - 2026-03-15

### 🐛 Bug Fixes

- independent auth with both browser and API key options - ([d1a9a0e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d1a9a0e1182b927e5938dcd624bf23c875b7ae5a)) - @Your Name

### Release

- update version to 0.4.3 - ([1308807](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1308807dc025859c4970ede79461bfdd89303c1c)) - @Your Name

## [0.4.2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.1..v0.4.2) - 2026-03-15

### 🐛 Bug Fixes

- rewrite OpenAI auth to use Device Code flow - ([75d34e0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/75d34e0fb7ed17f483a83156af1e7d3254002aaa)) - @Your Name

### Release

- update version to 0.4.2 - ([4f475d0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f475d05cde9d2a0f509d0d8237afd7d41fc03d7)) - @Your Name

## [0.4.1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.4.0..v0.4.1) - 2026-03-15

### ⛰️  Features

- add browser OAuth sign-in for OpenAI and Anthropic - ([b5af13a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b5af13ad1ec4d770144cb7e54ec02cf30d41d05d)) - @Your Name

### ⚙️ Miscellaneous Tasks

- update secrets baseline for agent module example strings - ([93d2a3b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/93d2a3bca585fc7dc95db5ec3c111a7cb3fe339d)) - @Your Name

### Release

- update version to 0.4.1 - ([a9cbfe2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a9cbfe2ee48e9e28db07961298ef1ba8ba360e8b)) - @Your Name

## [0.4.0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.10..v0.4.0) - 2026-03-15

### ⛰️  Features

- add agent mode to analyse command (--mcp) - ([a125217](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a125217b512b2a193cf31ab64030ff443140f9b4)) - @Your Name
- add agent mode (--mcp) and fix all output formatters - ([50ac102](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/50ac1028beb4ee7cdefe23e4f64438eba56d44a6)) - @Your Name

### 🐛 Bug Fixes

- add table/summary formatters for PCAP, detect, and beaconing output - ([c5a7177](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c5a71772dfb26a6b9c79718a59b06f1ba0ac4d5e)) - @Your Name

### Release

- update version to 0.4.0 - ([af8fe9f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/af8fe9f7472d4c3c36cfbbb4193c72f825699655)) - @Your Name

## [0.3.10](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.9..v0.3.10) - 2026-03-15

### 📚 Documentation

- add pipeline examples for failed auth and process execution analysis - ([07bb599](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/07bb599bd944d1ad793464da20acaf41c1608cff)) - @Your Name

### ⚙️ Miscellaneous Tasks

- ignore CLAUDE.md in git - ([84d5697](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/84d5697a5d5822d497bf2d2bc310f3ad35860542)) - @Your Name

### Release

- update version to 0.3.10 - ([0e5f618](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0e5f6182f0fe944a097bcf206edfb0f01ff441cd)) - @Your Name

## [0.3.9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.8..v0.3.9) - 2026-03-15

### 🐛 Bug Fixes

- summary and table formatters for analyse output - ([1e3dba8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1e3dba8a00234cf97f6606f8b089b12992899bfa)) - @Your Name

### Release

- update version to 0.3.9 - ([4db8d0c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4db8d0ca2f9c0f8eb865ee1fb0bf5872bf8e45e5)) - @Your Name

## [0.3.8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.7..v0.3.8) - 2026-03-15

### 🐛 Bug Fixes

- beaconing detection thresholds and byte_count parsing - ([65852de](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/65852ded69697ae953da3ca5c423d8cd64c58937)) - @Your Name

### Release

- update version to 0.3.8 - ([36c2bc1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/36c2bc14d359430a1ef6a17424ade7ad143f7ddb)) - @Your Name

## [0.3.7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.6..v0.3.7) - 2026-03-15

### ⛰️  Features

- major CLI and analysis improvements - ([13b1c97](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/13b1c97b454825e5fce526815b3e67a6176fbb99)) - @Your Name

### Release

- update version to 0.3.7 - ([e9c517c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e9c517ca0a2270e25a3618aea92710ad68ffad61)) - @Your Name

## [0.3.6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.5..v0.3.6) - 2026-03-15

### ⛰️  Features

- configurable connection with TLS auto-detection - ([769a7dc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/769a7dc56395fc1ca3901374e5cb543376ac8b99)) - @Your Name

### Release

- update version to 0.3.6 - ([98147c6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98147c65d5a68caf57c37b19fbaf65b7ad97540c)) - @Your Name

## [0.3.5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.4..v0.3.5) - 2026-03-15

### 🐛 Bug Fixes

- **(ci)** clone detection-rules before uv sync in test jobs - ([60ec9d7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/60ec9d7d63c489e2266f39708ea8f868ed7fac7b)) - @Your Name
- **(ci)** skip tshark tests that require system wireshark package - ([8ba8af5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8ba8af51c566310a5ec84bf3dcc990a1cab7fa80)) - @Your Name
- address SAST security findings (CWE-22 path traversal, hardcoded tmp, URL scheme validation) - ([9f2356b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9f2356b9d72cffec13f0eeaa73c377c724d43786)) - @Your Name

### 📚 Documentation

- rebrand to CrowdSentinel, update to British English, fix outdated references - ([fafa4b3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fafa4b3fc42d91c3ce6c0cf59762589c49088a04)) - @Your Name

### ⚙️ Miscellaneous Tasks

- add SAST pipeline, Renovate config, and secrets baseline - ([de5c800](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/de5c800b3178e02635ed446ccd7bb40bbef785e3)) - @Your Name

### Release

- update version to 0.3.5 - ([6269f62](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6269f62022536d2aa5ff218e0df390cc97d2f97f)) - @Your Name

## [0.3.4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.3..v0.3.4) - 2026-03-15

### ⛰️  Features

- rebrand server name and add installed size documentation - ([6daf73b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6daf73b56320967d74cc58e58a9fc73f1a9ac6f7)) - @Your Name

### ⚙️ Miscellaneous Tasks

- update server.json version to 0.3.3 - ([6a2a57d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6a2a57dd9ee0e028ccf0df5065dee6bcc6e61c78)) - @Your Name

### Release

- update version to 0.3.4 - ([521d3f5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/521d3f5afe1e21b3e246455bad48885d4a147d94)) - @Your Name

## [0.3.3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.2..v0.3.3) - 2026-03-15

### Release

- update version to 0.3.3 - ([824fc2e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/824fc2ec0d94ebe638a46178b54ff37c8a557e63)) - @Your Name

## [0.3.2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.1..v0.3.2) - 2026-03-15

### ⛰️  Features

- add production TLS and authentication support - ([2195564](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/219556466167917b91a2f90e4f073b728267fc33)) - @Your Name

### 🐛 Bug Fixes

- use raw URL for demo video auto-play - ([0381f9e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0381f9e25b1a4ac84d1b22a4bd4507bf35d805db)) - @Your Name
- use markdown image syntax for video embed - ([3cfc83e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3cfc83e87d748ed79b8f12f4f90baa191b5ad026)) - @Your Name
- bust cache on Python version badge - ([7df51b8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7df51b801c6ac43a0bb848fd49ed74f36f62f097)) - @Your Name
- resolve path issues for PyPI-installed package - ([235447f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/235447f0c039b3e9b0b560e14ce2b62b9440ba82)) - @Your Name

### 📚 Documentation

- add demo video (13MB, 720p, no audio) - ([ac4192c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ac4192cb587ea9bc007e274698c6039baf02f989)) - @Your Name
- add demo video section to README - ([2daedee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2daedeea8a0408c7c57beb9ae978331047e447d0)) - @Your Name
- fix demo video embed with HTML video tag - ([98adb3e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98adb3ef12546e79c1bd30a8880851248a16e229)) - @Your Name
- add demo video - ([89cf2dd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/89cf2dd2b602d83582152244283026742d31ee2d)) - @Your Name
- embed demo video in README - ([9772ee5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9772ee51aa17f3ed543b5a148ba9f266b36b9794)) - @Your Name
- add MCP Official Registry link to README header - ([8a1fc51](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8a1fc513b08110e8a29aa95c36d77113281778a5)) - @Your Name
- add PyPI install badge, MCP/PyPI links, and clickable demo thumbnail - ([f21b233](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f21b23350d3ae4c9a13e46263d48b4f405278075)) - @Your Name

### 🎨 Styling

- add CrowdSentinel module docstrings and project comments - ([7bff001](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7bff001191de4b52b914cbca61a500593eb67952)) - @Your Name

### ⚙️ Miscellaneous Tasks

- clone detection-rules in PyPI publish workflow for TOML rule bundling - ([19d57d9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/19d57d9912b3153211cc530ec7ea5a10ad4936c1)) - @Your Name
- build wheel directly from source tree, skip editable install - ([1acf825](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1acf825774015385439b900359b597eda880493f)) - @Your Name

## [0.3.1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.3.0..v0.3.1) - 2026-03-14

### ⛰️  Features

- document multi-client MCP support - ([80f9214](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/80f921454289f7d9d67d93de3a29704fdd70070f)) - @Your Name

## [0.3.0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.9..v0.3.0) - 2026-03-14

### 📚 Documentation

- update README for self-contained pip workflow and roadmap - ([707bab6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/707bab6492b1b7c33630705097e65a91a8f818d5)) - @Your Name

## [0.2.9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.8..v0.2.9) - 2026-03-14

### ⛰️  Features

- add 'crowdsentinel setup' command for self-contained pip installs - ([9981044](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9981044231363dde79d144e38ffc13f2e409c110)) - @Your Name

## [0.2.8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.7..v0.2.8) - 2026-03-14

### 🐛 Bug Fixes

- add -p, --tactic, -s, -l short flags to rules subcommand - ([909dd5c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/909dd5c860b603283854b47218be02be50ef9a89)) - @Your Name

## [0.2.7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.6..v0.2.7) - 2026-03-14

### ⛰️  Features

- add pcap and chainsaw CLI subcommands - ([86cfce4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/86cfce469feeead40517e03f8a24da06cb8ac970)) - @Your Name

## [0.2.6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.5..v0.2.6) - 2026-03-14

### 📚 Documentation

- highlight investigation state in project description - ([b37392b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b37392b48bd0b06bff3dbd9671852f554394a98f)) - @Your Name

### ⚙️ Miscellaneous Tasks

- upgrade mcp-publisher from v1.0.0 to v1.5.0 - ([29e6d80](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29e6d8018f65291a5c7eb32472e3c7269852f16a)) - @Your Name
- add workflow_dispatch trigger to MCP publish - ([2119e99](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2119e99228b4181bbce95641780aee10ad9787aa)) - @Your Name
- fix mcp-publisher download URL for v1.5.0 naming convention - ([2983794](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29837943fc47afe1dd45fc385aded359d255c36d)) - @Your Name

## [0.2.5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.4..v0.2.5) - 2026-03-14

### 🐛 Bug Fixes

- logo with interior black preserved, only outer padding removed - ([1f5cbaa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1f5cbaa956c0e31de8639f707d47270e7d3b11de)) - @Your Name

## [0.2.4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.3..v0.2.4) - 2026-03-14

### 🐛 Bug Fixes

- transparent logo and bump to v0.2.4 - ([ef60bab](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ef60babc5b0bf479ecae81466980ac82c2c89f37)) - @Your Name

## [0.2.3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.2.2..v0.2.3) - 2026-03-14

### 🐛 Bug Fixes

- use public repo URL for logo so it renders on PyPI - ([41e5139](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/41e5139db4890aaf0f0440c85d7ef0e96e891b1f)) - @Your Name
- use relative path for logo to render in private repo - ([05164c0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/05164c0425da23b0f6a971d632daec488be759f1)) - @Your Name
- logo and badges for PyPI rendering - ([67bb2d5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/67bb2d5f922416c1936f8e9d1600dc6b8a81c2ca)) - @Your Name

## [0.2.2] - 2026-03-14

### ⛰️  Features

- CrowdSentinel MCP Server v0.2.2 - ([66b86bc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/66b86bc3a5db2c7ded913036c4c476d86d2bac89)) - @Your Name

### ⚙️ Miscellaneous Tasks

- simplify PyPI workflow to single package - ([eb84f35](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/eb84f35c0ee238151709e24905aec0cf5e985711)) - @Your Name

<!-- generated by git-cliff -->
