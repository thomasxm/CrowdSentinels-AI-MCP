# Changelog

## [0.7.3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.7.2..v0.7.3) - 2026-12-06

### ⛰️  Features

- setup connects the Velociraptor server; IR writes the host holds posture reads - ([174a3e1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/174a3e1ee8a4027917f4ce96b16f68814d2e4627)) - @Your Name

### 🐛 Bug Fixes

- **(holds)** every name of a held host is kept, and holds match the way posture matches - ([f040342](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f040342e8b200d8b483cd962578f4d03592738b6)) - @Your Name
- a base install (no extras) starts again: no module-level yaml or fcntl - ([1d0e307](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d0e30782ad62726bee3e9aee626fd2101aef255)) - @Your Name

### 📚 Documentation

- update CHANGELOG.md for v0.7.2 - ([5c3e383](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5c3e3831256b55f71938d8f256d84c555f8087ad)) - @github-actions[bot]
- install sizes measured on 0.7.2 with posture; posture first run works from PyPI - ([44d351c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/44d351c4a1cacd7354bdd6b54547dbfe1e260842)) - @Your Name
- 145 tools and when each registers; connecting to a remote Velociraptor server - ([bbedacc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bbedacc65e4a86bb95e7db5bd047408f2b79bd42)) - @Your Name
- count both MCP servers: 224 tools (IR 145, posture 79) - ([b503b5c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b503b5c812a3f2d3cb1c08a43dee4742b7840238)) - @Your Name
- README architecture shows both MCP servers; posture tools acknowledged; range doc moved out - ([03ed3d2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/03ed3d2151d5f93fd9697f2688d1d4a36fec2cdc)) - @Your Name
- the README's posture quick usage is the flow that works from PyPI - ([c71dfeb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c71dfebbaaf21c872dd9ee53db15f681875600a3)) - @Your Name
- the README's posture quick usage goes on to fix: plan, approve, apply, verify - ([32313de](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/32313deff4601562fad766fc9782d0200dfbaf23)) - @Your Name
- README: patching is off by default, on through the setup answers (as the runbook does) - ([d6ae2c7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d6ae2c7dbb5499397b7389ccaeed8c024aab6495)) - @Your Name
- posture's fix loop as it ran live: python3-apt, what show lists, package rollback - ([4da6787](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4da6787e89f1f143206f141bebd973672df1c8b9)) - @Your Name
- POSTURE.md requirements: Debian/Ubuntu targets need python3-apt to be patched - ([0a4f4ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0a4f4ea3cba0f45135089c5a8ecc72c6cad499ba)) - @Your Name
- README: drop the test-run paragraph from the posture quick usage - ([6dfdb47](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6dfdb47b90307fdcc9d1ae50462d0989e6f17033)) - @Your Name

### ⚙️ Miscellaneous Tasks

- **(release)** v0.7.3 — Velociraptor connected by setup, IR host holds, base-install fix - ([789be05](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/789be054c31eeee38a2eb91d06c991d58d3a4a7e)) - @Your Name

## [0.7.2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.7.1..v0.7.2) - 2026-12-06

### ⛰️  Features

- **(decode)** explicit recipes over MCP and a crowdsentinel decode command - ([2e9d070](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2e9d0709773fded4b63df109eebda8b5607eaa3c)) - @Your Name
- **(decoders)** every chepy 7.6.0 decoding operation, inside CrowdSentinel - ([b15791d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b15791d6a95cfe8348d31efe058bff33727f7358)) - @Your Name
- **(deobfuscate)** the decoders' long tail at every layer, gated on new evidence - ([9b09b96](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9b09b962851785594882b2d068bd10f92efcce40)) - @Your Name
- **(mcp)** per-tool-call logging on both IR and posture servers - ([8efaa55](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8efaa55881529451125a0cdeb248c003c2c5fc2d)) - @Your Name
- **(posture)** setup shows progress, refreshes stale feeds, and takes over from an earlier setup run [skip ci] - ([a3de858](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a3de858a21d7221b48d4e191a8604ec3a547215a)) - @Your Name
- **(posture)** the sign command names the approver's key file when it is on the controller [skip ci] - ([6d56951](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6d569513f8a1979cef43a5f92d7f3a2ade1f769b)) - @Your Name
- **(rules)** a rule's fields found in the index it runs on, rewritten and re-run - ([5329211](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5329211ec9d9bd6be04bd9ae679f59bc37cc76cd)) - @Your Name
- **(scripts)** posture-quickstart.sh — one-command posture bring-up + MCP - ([76fb056](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/76fb0562055d0680fcd7606d359c1d095cee570b)) - @Your Name
- **(scripts)** posture-mcp.sh shows every posture MCP tool call live, or starts the server from the local install [skip ci] - ([e24490c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e24490c7c9378014feb73fd058683f75a7f184fc)) - @Your Name
- **(scripts)** posture-mcp.sh watch in colour on a terminal [skip ci] - ([aea2306](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aea2306f2289c5c24634a5f05c43238935ddd03c)) - @Your Name
- **(setup)** the install asks about each optional tool; setup and doctor list them - ([693fb92](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/693fb92bcb80b885e4c905164900373ee82acaa0)) - @Your Name
- **(threat-intel)** provider names that work, keys asked for, set_threat_intel_key - ([f630beb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f630beb7b11f4ac266246a92250b15d7b027c4ca)) - @Your Name

### 🐛 Bug Fixes

- **(ci)** main's lint and 3 tests, red since the per-tool-call logging - ([faa73f0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/faa73f0d0c968fd2cb7931f2f93e4cd0c306b538)) - @Your Name
- **(cli)** the CLI runs without the posture extra; posture says how to add it - ([88c11b2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/88c11b2a2a50c365dbe9f62c966a1f83a1461606)) - @Your Name
- **(decoders)** bounded decompression; no chance matches from noise; a bulk budget - ([d107bfb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d107bfb9a6fe9a994687a0e818e4867f29644203)) - @Your Name
- **(decoders)** review defects: two hangs, a crash, slow bulk analysis, a missed URL - ([ea3b724](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ea3b724051985f83132785e5779f631cb40502da)) - @Your Name
- **(decoders)** second review: regressions in the bulk gate, ATT&CK mapping and time bound - ([a328879](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a3288790ccdcef1e4a119e5fc99d5acb931285ec)) - @Your Name
- **(decoders)** third review: a running long-tail total, a look-ahead a decoy cannot block - ([2af3c84](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2af3c849cb3b09a7b3fca651aab894f4319211e6)) - @Your Name
- **(decoders)** fourth review: the look-ahead examines what fits; probe runs per text - ([634bd5f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/634bd5f3c0888b000e2026232d834ed67d867d87)) - @Your Name
- **(decoders)** fifth review: probe 4 runs per token, not 64 per text - ([d0902ce](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d0902cecafc5ddcb04e697b2434bda7047039dc8)) - @Your Name
- **(decoders)** sixth review: probe every run, within what the bulk long tail decodes - ([e34d8ff](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e34d8ff6c129775dcaa8318ad9f3b30212403c90)) - @Your Name
- **(ioc)** list- and number-valued fields no longer crash bulk analysis - ([db86a89](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/db86a8984866beadab2d508ad0662dffec0d8a40)) - @Your Name
- **(ioc)** one IoC per item of a list-valued IP, user, process or host field - ([2f3900e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2f3900e1cae38c97423e7f456c3692a62e9472d6)) - @Your Name
- **(ioc)** flatten lists inside lists for IP, user, process and host IoCs - ([1fbff19](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1fbff1913e319eb9a24b0df77aac57d92afab4e6)) - @Your Name
- **(logging)** tool calls reach the terminal after the HTTP server starts - ([af8bfb5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/af8bfb5a65a44ec6e1f63a983504d79a89b1f0db)) - @Your Name
- **(mcp)** route tool-call logs to the per-server logger tree - ([e63386f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e63386f945f9f53a50ad866e83f0d7cabffa99e9)) - @Your Name
- **(posture)** feeds stay fresh while the publisher has nothing newer; unrequested opt-in feeds never fail data status [skip ci] - ([9c7b664](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9c7b6645b3e4392d1e8afcc91d198ea35ba75185)) - @Your Name
- **(posture)** setup takeover, feed refresh failures and posture-mcp.sh key, from the PR 70 review [skip ci] - ([1fe070e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1fe070e55b2f53a6c6b54d7315892947773c6425)) - @Your Name
- **(posture)** Windows scans close what is gone; plans fix only what is there [skip ci] - ([6ae3c71](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6ae3c71cf23fb9c3e551158fba2f26e3fc6d4eef)) - @Your Name
- **(posture)** a quarantined drop-in restarts its service; root:root files lose group write too [skip ci] - ([5f3c484](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5f3c48407761fc18c271b03e776313e45484c616)) - @Your Name
- **(posture)** the PR 70 review's five defects - ([02a2c2d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/02a2c2d81ec73610f28758f06dde37e8a7e49381)) - @Your Name
- **(posture)** read a finding's title and advice where the store keeps them (posture.untrusted) - ([799b95d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/799b95d006805c58e922e0132baaa1637f7a1662)) - @Your Name
- **(rules)** a rule batch stops before it knocks Elasticsearch over - ([f4c5700](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f4c5700082bdb6bbae4325fc5447a1bccf720d78)) - @Your Name
- **(rules)** a keyword rule searches a bounded list of text fields, not every field - ([94d7842](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/94d7842cb06767e185febb3883d39184d4cb3e46)) - @Your Name
- **(rules)** suggest_rules_for_data test-runs the rules and lists the ones that fire - ([8310a1e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8310a1e56ee46a71acb1670a2b01f5ee7494e98f)) - @Your Name
- **(setup)** the decoders are built in, so no chepy option; real rule counts and version - ([4e6c93a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4e6c93a0ab835f027c6c91ec1fa3d0175a3bd8fb)) - @Your Name
- **(threat-intel)** a provider's flag or its lack of data is never reported as clean - ([07646d6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/07646d6de7a6480c0af9569377f44f9d4016f27e)) - @Your Name
- review of the rule-field, logging and threat-intel changes (7 defects) - ([5bdc44c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5bdc44ce49a8a9f1d44d91a61eb65b227e102ae1)) - @Your Name
- review of the rule test-run, keyword bound and verdict changes (8 defects) - ([0656208](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0656208238999089bb18b4f048bdc53236ddcb6c)) - @Your Name

### 🚜 Refactor

- **(decoders)** drop the copied encoders nothing uses; name every operation in a test - ([d7151d9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d7151d9816ad39e6e90331476ddaf06ed5a16ca7)) - @Your Name

### 📚 Documentation

- **(readme)** add Posture subsections to Installation + CLI Usage - ([bf051e3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bf051e3239897c4b99921f40538929e79053c7a8)) - @Your Name
- update CHANGELOG.md for v0.7.1 - ([153c82e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/153c82e1fe7d777ea1061b61f740de978930b4ff)) - @github-actions[bot]
- README intro covers threat hunting, incident response and posture remediation [skip ci] - ([b2db722](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b2db72248c25563af9587eda5b578e2fd4f267cd)) - @Your Name
- a README that fits on a screen; the detail moved to docs/ - ([2a07c94](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2a07c94cccdc76527ecdc0dc3b9c30a6504c2d05)) - @Your Name

### 🧪 Testing

- **(posture)** private_key_file finds the approver's pair by its key in any folder - ([5a0f855](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5a0f855355457e7d05ad4e808cba74b3e9a4b734)) - @Your Name

### ⚙️ Miscellaneous Tasks

- **(release)** v0.7.2 — live-hunt fixes, rule test-run, threat-intel keys and verdicts, chepy decoders - ([7b974b9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7b974b9bf26052a1aa2803157474be421ed20905)) - @Your Name
- prek replaces pre-commit; lint commit messages and branch names [skip ci] - ([ed8ae15](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ed8ae1536d10133b7feecf8114abeed6ff0101fa)) - @Your Name
- automatic runs do only SAST; tests, lint and other scans on demand - ([32aea61](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/32aea61e335fb1a012c3e584add44cb2a9bbc978)) - @Your Name

### Merge

- posture setup and feeds, Windows scan truth, PR 70 review fixes, main's CI fix [skip ci] - ([67e5055](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/67e5055ddd7f28e547de94f5f9ca958e990ba7ad)) - @Thomas M
- the install asks about each optional tool; the CLI runs without posture [skip ci] - ([0767b65](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0767b650dd13d1aa62966cc9b1a4fb39b8d4ba3a)) - @Thomas M

## [0.7.1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.7.0..v0.7.1) - 2026-12-01

### 🐛 Bug Fixes

- **(ci)** 3 pytest + 5 ansible-lint failures from v0.7.0's first CI run (#68) - ([34297c0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/34297c0cf7825abade4b8d649689e4da7e656ec4)) - @Thomas M

### 📚 Documentation

- **(readme)** move Posture emblem to the Posture section header - ([c8c7e41](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c8c7e41f4dfb4d77af22083a3dbe4ded15fbd952)) - @Your Name
- **(readme)** Posture gets its own banner + 320px logo + title + nav link - ([1e6da72](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1e6da721f4633084f0465b678d05249669a16cde)) - @Your Name

### ⚙️ Miscellaneous Tasks

- **(release)** v0.7.1 — JUnit export, interactive apply, held-pin graceful plan - ([0aaf370](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0aaf370e521a2fbbf3c16d97b8f2781758fc0a71)) - @Your Name

## [0.7.0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.6.0..v0.7.0) - 2026-11-30

### ⛰️  Features

- **(posture)** Linux demo gaps - safe library quarantine, sshd host-based, no-password services, network notice (#64) [skip ci] - ([de6c29e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/de6c29e2255b9d45992db1c6d72b17238b719aae)) - @Thomas M
- posture toolset phase 1 foundation (scope guard, inventory, ledger, read-only MCP server) - ([b78c73d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b78c73d09b93587751354b5f216a5617f68f699e)) - @medjedtxm
- posture ansible-runner executor with check-access (phase 1, slice 2) - ([0b08872](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0b08872347b4cf5bccd5dadc57028e3a5394def8)) - @medjedtxm
- posture tool store with a generated, upstream-verified lockfile (phase 1, slice 3) - ([14f1028](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/14f1028427cb02e3ed3dbd63fabd5955e5c873b4)) - @medjedtxm
- posture IR host holds and findings store (phase 1, slice 4) - ([e728eb3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e728eb30661254993030a1c3516e27a68e4be1a2)) - @medjedtxm
- posture setup engine and `crowdsentinel posture setup` (phase 1, slice 5) - ([78bc84f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/78bc84fbd3ab7795efa5ff625e7f40191fd8a7f6)) - @medjedtxm
- setup.sh --with/--only posture, pinned collections, venv check, uninstall (phase 1, slice 6a) - ([a5f50fb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a5f50fbb04cdc0bfc3c62091ae0483856af2f5b8)) - @medjedtxm
- posture system mode: service account, root-owned venv, sudo-gated operators (phase 1, slice 6b) - ([52c9e26](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/52c9e2653e79d76a91bf8089b7fe18caa51af747)) - @medjedtxm
- posture rollback, crash-safe setup and ledger, Elasticsearch findings store (phase 1, slices 7-8) - ([19a3107](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/19a3107fbba67b36b421125f9cf9c4057280d728)) - @medjedtxm
- posture HTTP transport with JWT auth and systemd service units (phase 1, slice 9) - ([224714c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/224714c68048eaf914b5a405756af7d27b90154f)) - @medjedtxm
- posture execution environment: playbooks in a pinned container image (phase 1, slice 10) - ([7e1ada0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7e1ada0b9c9beb583bc7e008f4c80050aa000dbe)) - @medjedtxm
- posture P2 OS package CVE scanning (scan, data, SBOMs) - ([e12692b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e12692b3668e522a416cbf9dbc4882de5684c873)) - @medjedtxm
- posture P2 stored inventories and SBOM re-matching - ([496700d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/496700d1ca7563592ec2f5db79818e1d01310bf8)) - @medjedtxm
- posture P2 prioritisation (KEV, EPSS, SSVC, BOD 26-04 due dates) - ([7d8d072](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7d8d0722489ca9a2640aaeb28f4b68eb625f9383)) - @medjedtxm
- posture P2 scheduled jobs (data refresh and SBOM re-match timers) - ([d2ceeb2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d2ceeb2c5154d807f61966a9c1549316770b9c67)) - @medjedtxm
- posture P2 scans from MCP (prepare/start, run queue, worker) - ([6610587](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/66105876991d75cc42219bef9d4b1d5ab82631b3)) - @medjedtxm
- posture P3 integrity and hardening layers, IR leads export - ([716a6e5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/716a6e52e4c0f723b204dce20a1ed299abd467cc)) - @medjedtxm
- posture OS end-of-life status from endoflife.date - ([615fc58](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/615fc583aa027aae7b64c6e2ba52a839a52be19c)) - @medjedtxm
- posture OpenSCAP benchmark scan (config layer) - ([fc541b9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fc541b9cf0dbf2d6d2d5dd34da4d41393eec77dd)) - @medjedtxm
- posture remediation plans and approval (P8 slice 1) - ([1f954e8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1f954e8b5448cd1499f376a573fafd4acc40f025)) - @medjedtxm
- posture remediation apply and verify (P8 slice 2) - ([30b77f8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/30b77f8ae8277d7298169bb9b13e958462c0a13b)) - @medjedtxm
- posture rollback plans and MCP remediation tools (P8 slice 3) - ([2210e81](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2210e819384e62ab3ed58e2de95195f9c72e12f0)) - @medjedtxm
- posture ring-by-ring rollout with soak (P8 slice 4) - ([e814b67](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e814b6705480bd70c5ccf7aa8c95dc4cc2f91c7d)) - @medjedtxm
- posture configuration remediation of failed OpenSCAP rules (P8 slice 5) - ([32e4b3f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/32e4b3fb0aac1cdb28f073d3384c87f83e2564e0)) - @medjedtxm
- posture network layer with nmap (P7 slice 1) - ([dadc333](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dadc333df788a7fd15d53fa8521ed3ecaf110e4c)) - @medjedtxm
- posture network discovery of hosts in no inventory (P7 slice 2) - ([fb42bc3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fb42bc3a9215cf782cc9b7ff63dac13ae2a5b554)) - @medjedtxm
- posture upstream MCP gateway with an OSV-Scanner preset (P5 slice 1) - ([054643e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/054643eed993732a0ce9e9c3b345ce601bf87dd1)) - @medjedtxm
- posture content packs, Nuclei, and kernel/systemd/binaries/lynis scan layers - ([2b44a56](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2b44a569c9b26ae9b64c605cf0e4a2bc5923fb4b)) - @medjedtxm
- posture Windows OS vulnerability scanning (Microsoft security updates) - ([fc264e2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fc264e214fdbee792b9e46bdd0bc6ddeeac058cd)) - @medjedtxm
- posture FreeBSD scanning (VuXML), no-TTY SSH, systemd < 250, python3-apt reason - ([62366ed](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/62366edc8041759173147a772d90d4aeb126381e)) - @medjedtxm
- posture Windows config layer from HardeningKitty finding lists - ([6fb9f96](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6fb9f966bbc74df39a9e4e067be1adb94c29c602)) - @medjedtxm
- posture operations and signed approval over MCP - ([3f36f50](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3f36f504f2050cb4b759830e013ad039d17e55cf)) - @medjedtxm
- posture scope import, IR-hold grants, tokens and setup apply over MCP, signed by a person - ([c82d3e9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c82d3e970ab7c3095b779be2f3a17ffeb7ff0d93)) - @medjedtxm
- posture CLI and MCP feature parity, enforced by a test - ([b5f8f4d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b5f8f4dfeda9e1ee912dc23ca2e2684ffd5857d0)) - @medjedtxm
- posture Windows administrator checks through an opt-in audit identity - ([d0f4a6b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d0f4a6b5cfc8cc1d8c237409f228d29120f60c8e)) - @medjedtxm
- posture Active Directory layer (scan --layer ad) - ([ae2f560](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ae2f560742dda249863954c66e56c00242763f18)) - @medjedtxm
- posture Active Directory remediation guidance (CLI and MCP) - ([bebc140](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bebc1408d8ac3cb30b3367167227f29d60cbf706)) - @medjedtxm
- posture AD CS checks in the AD layer (ESC1-4, ESC9, ESC15) - ([51590db](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/51590dbd41d310b4a9a2b8b72e16f773c8b765fa)) - @medjedtxm
- posture imports PingCastle health-check reports - ([428010a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/428010a96d2894665f2c9fdc666ab366d44f2a38)) - @medjedtxm
- posture imports Locksmith AD CS reports - ([411c4b5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/411c4b5e85bc9a277aa44f33204eb16da26ba6b1)) - @medjedtxm
- posture talks to the organisation's BloodHound CE - ([3f2976c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3f2976c68c594ef0abe56426c44ac722d04b443e)) - @medjedtxm
- content packs may be release zips; SharpHound CE pinned - ([0e36e6e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0e36e6ef56a74eb0ff2c91f93f4be1d765169bf3)) - @medjedtxm
- posture collects a domain for BloodHound (scan --layer bloodhound) - ([96e7c52](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/96e7c5218927ac24c3b112793da1b50e01c1658b)) - @medjedtxm
- posture assesses a domain in BloodHound (bloodhound assess) - ([c556992](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c55699296762ba389776da0dc1468d7a34bdaf1d)) - @medjedtxm
- read-only BloodHound questions (bloodhound query, lookup) - ([495277f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/495277fe1c3849a02328cba2712b13e6af81eef6)) - @medjedtxm
- signed offline bundles and setup --bundle (P9) - ([f7bc537](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f7bc537a63b3c80a26a413b74645550d9c3b2112)) - @medjedtxm
- vulnerability data in offline bundles (P9) - ([87fa877](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/87fa87741a44a55cf885a7ab22d1a64ef89a345b)) - @medjedtxm
- the execution-environment image in offline bundles (P9) - ([0af0160](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0af01602db8a13943d3b2749c63aa6a60b04d890)) - @medjedtxm
- run posture playbooks on Semaphore (P9, D1) - ([38b3168](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/38b31682c8adc7ecbf00cacea0fd626420862add)) - @medjedtxm
- reach hosts in segmented networks through a jump host - ([3a43a8d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3a43a8d2c81def653887da4af08d92ed6e0803c8)) - @medjedtxm
- export findings as ECS, CSV, OCSF or an HTML report - ([714f7a7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/714f7a76ed887c62f7bea973608d55f435b6ce14)) - @medjedtxm
- webhooks: ledger events posted to the organisation's systems - ([0fe27c0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0fe27c02e051edc240c1a385f9b1ca3fe34c88bd)) - @medjedtxm
- several teams on one controller (tenancy) - ([9736941](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/973694122e8f7b717f402af78425dcd1f888015d)) - @medjedtxm
- export to DefectDojo (Generic Findings Import); scale harness - ([1fa0141](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1fa01417d7584735eb1e88ca29c0c6bab420caff)) - @medjedtxm
- IR <-> posture bridge: handoffs, the activity index, hunt annotation, posture context (P10) - ([bb15753](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bb15753f1585c3c90e5e46dc438a46dcbfb69be2)) - @medjedtxm
- change-ticket approvals (remediation.approval_backend: itsm_webhook) - ([58996d3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/58996d30cb9663e171c28b9e05198ce739673592)) - @medjedtxm
- fleet views (scanners, host summary, exposure, CVE lookup) and Kibana saved objects - ([ef2f71a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ef2f71adec88636c9dfad75ff3f459ad6ced99f1)) - @medjedtxm
- exceptions (risk acceptance, VEX not_affected, false positives) with approval and a mandatory end - ([f233109](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f233109a55eac2a1cc9fb34656cb4805297511f2)) - @medjedtxm
- SLA policy packs: PCI DSS v4.0.1 and the organisation's own mapping - ([806ce14](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/806ce14eab0cf4e306b66b4ab282e33b1265f099)) - @medjedtxm
- AD guidance for findings imported from PingCastle, Locksmith and BloodHound - ([30f0533](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/30f0533bd5ff9bbf0797e0d5240bbc0466c1fd26)) - @medjedtxm
- triage layer (accounts, keys, sudo, cron, capabilities, sockets, sshd) - ([83d4eca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/83d4eca1ea79233f5a8a046d26bd1069ab37deb7)) - @medjedtxm
- target onboarding (plan -> approval -> apply) for Linux hosts - ([d498e9d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d498e9dadd03d6c6055f54d825735fe49a121a4e)) - @medjedtxm
- the upstreams setup step - ([728db71](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/728db713a89401530e787ee606314ffba6695858)) - @medjedtxm
- LVM snapshots before patching (remediation.snapshots) - ([74cf01e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/74cf01e15107521d1f46d9e1ed0343b8b717d16f)) - @medjedtxm
- Trivy MCP server as an upstream preset (offline filesystem scans) - ([1f55cb5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1f55cb563a2c2335b90e39c34eca82064c7f2e9a)) - @medjedtxm
- ComplianceAsCode content-mcp as an upstream preset (cac), in its own pinned environment - ([01a07fc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/01a07fc5c4dbcbbab3304952c354fd534395c026)) - @medjedtxm
- Fleet's fleet-mcp as an upstream preset (fleet), operator-built and pinned - ([0d6cbbe](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0d6cbbe4ea6042aa4acd27bb0e74ec1b5dc902e5)) - @medjedtxm
- Windows updates through approved plans (os_patches layer) - ([4ba5e06](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4ba5e0656f35579f2186e835687a228d594eaf57)) - @medjedtxm
- full software inventory with the Linux package scan [skip ci] - ([bfc807b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bfc807bebca34920fc7c999bfcf55376c1191bf6)) - @medjedtxm
- every route to root judged by effect, not by program name [skip ci] - ([241ded3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/241ded3b8191dac37f23b86e17e390c862bb49cd)) - @medjedtxm
- file modes and unowned files against the packages' own record [skip ci] - ([35e62b4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/35e62b4cd7c6a8cfaa0b772a146f27ca56527325)) - @medjedtxm
- what root runs automatically, traced back to the packages [skip ci] - ([38f7081](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/38f7081ce800fa4ab0c160114910262961961d2d)) - @medjedtxm
- benchmark scans send posture's pinned SCAP content to hosts without it [skip ci] - ([b08b9b1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b08b9b1805798ddf5a5c53729b6494c644a1ba7f)) - @medjedtxm
- onboarding installs OpenSCAP and places pinned benchmark content [skip ci] - ([1011b37](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1011b37d0fb9a6543a5f6c87b820a9a4ea124f17)) - @medjedtxm
- pfSense configuration in the config layer, judged from facts its own PHP reads [skip ci] - ([c74371a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c74371ab1af856594cd50dcd96f19a7607adea56)) - @medjedtxm
- who may log in with no password, by effect (PAM stacks and trust files) [skip ci] - ([b8534ca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b8534ca6c7b05f5181e67fa0deec29ee3b10a65c)) - @medjedtxm
- Exchange, SQL Server and Office LTSC security fixes in the Windows os_packages layer [skip ci] - ([684fc78](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/684fc7839e4ba4baaa74109b4c194377c00aa16e)) - @medjedtxm
- start-stop-daemon, su, runuser, systemd-run and doas read through to what they run [skip ci] - ([d13bf16](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d13bf1658425fa05bd58d4d33348a27be02007c4)) - @medjedtxm
- Windows autostart check (integrity layer): entries read with Windows' rules, judged by signature and ACLs [skip ci] - ([adcf55a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/adcf55af3f7b2f4f9a425734ccde37f005ff79c6)) - @medjedtxm
- Windows autostart as the audit identity where a host names one; unreadable files are not unsigned [skip ci] - ([f61b937](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f61b937ee045c9126ec4f6e46735d3be152609ed)) - @medjedtxm
- cmd's start and call followed to what they run; Windows PowerShell's first operand read as a command [skip ci] - ([9222566](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9222566cf753311146cd2a3b5de354878bf43f63)) - @medjedtxm
- posture fixes what its Linux checks find, and every finding names its fix [skip ci] - ([a4e8836](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a4e883659b3ac1f57a63d164f6c3df6640363d99)) - @medjedtxm
- posture fixes what its Windows checks find: startup entries, permissions, the baseline [skip ci] - ([5a261f7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5a261f7d72edf56dc4b7f8fed93180b40b05b896)) - @medjedtxm
- posture fixes what its pfSense check finds, through pfSense's own config code [skip ci] - ([062a865](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/062a865305f2c1ce2c2566df2a842ef4d426a010)) - @medjedtxm
- Lynis, nmap and Nuclei at full strength by default [skip ci] - ([9aef2ec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9aef2ec95193dbd5023655164496660a846b891a)) - @medjedtxm
- posture names accounts with weak or empty password hashes [skip ci] - ([97ec56f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/97ec56fa5caa849136fa60141ec8aef9d648db43)) - @Your Name
- posture flags interpreter autoload hooks that run at every start [skip ci] - ([8284e68](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8284e68a8eab3ac92638e3e253cc4c3d6e41237c)) - @Your Name
- posture lists keys in non-default AuthorizedKeysFile locations [skip ci] - ([184301f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/184301f3c6d6d90d01eb29eced48c1ba4ed86874)) - @Your Name
- posture flags packages held or pinned back from their updates [skip ci] - ([f4bc722](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f4bc722458c0b6eaf30bef11335b2d69b01adae8)) - @Your Name
- posture flags network services configured for unauthenticated writes [skip ci] - ([107d09f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/107d09f53d3abaab7ab93710cd90c573a96f62ce)) - @Your Name
- posture quickstart — a first-run wizard that writes scope + answers and sets up [skip ci] - ([c054da8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c054da88e7e805ebc7efbc92b643fea2656b3941)) - @Your Name
- posture export adds SARIF + XML, and an interactive self-contained HTML report [skip ci] - ([4405a5d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4405a5d553b6608c9a978b0f8393cfcfcad7d124)) - @Your Name
- approval request names the approver key to sign with (identity + fingerprint) [skip ci] - ([2d4f174](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2d4f174cee5478755f780cc80b27a5f33b365e72)) - @Your Name
- setup.sh ends with what is left for the user [skip ci] - ([5469776](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5469776d4bdf5b5fdc28671fad9455595e8c7c0d)) - @Your Name
- script to add or remove the MCP servers in Codex and Continue [skip ci] - ([39110cb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/39110cb20d1a7867464849373de55a26720041f5)) - @Your Name
- posture Windows config + AD behaviour detection and remediation (#65) [skip ci] - ([43be6e2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/43be6e20b8eb9b9c761eefdf19420a4ff4feb5bb)) - @Thomas M

### 🐛 Bug Fixes

- **(ci)** the two new identity task files are tasks to ansible-lint; semgrep note on the flagged line - ([c3b414e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c3b414e905c3ed32bd450f5c902085102f798435)) - @medjedtxm
- **(deps)** mcp 1.11.0 so one client's session cannot take the server down (#67) [skip ci] - ([5a9b6a4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5a9b6a49677bfb23cf644d5d55148d990bbb4675)) - @Thomas M
- posture Windows scans on a domain controller (NTDS keys, no Trivy data needed) - ([5d087f7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5d087f7001250580cd6a2fb299bf626fa16688c4)) - @medjedtxm
- posture AD layer, AD guidance and audit identity (independent review) - ([4eb0e75](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4eb0e75abc871d5978d19e6aba357d3468794911)) - @medjedtxm
- posture approval gate, what is signed is what runs (independent review) - ([b1f8d2b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b1f8d2bf714f7d42054c40cdb5bdbf991918d221)) - @medjedtxm
- posture gate review round two, CI green, bugs found by direct tests - ([82b72f4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/82b72f41263d4621ffb036d9c981f1043553747a)) - @medjedtxm
- AD CS reads never retire findings on a doubtful read - ([aeca871](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aeca8717868219cd681c6f74219e1faa83d3936d)) - @medjedtxm
- a PingCastle report with a rule posture cannot use retires nothing - ([8937b8e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8937b8ea7324511f32a59d9d17cb4116b2644298)) - @medjedtxm
- AD CS partial reads from review of aeca871 - ([569a6b0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/569a6b0fa820922b9a548dd221ff51b2995d57b1)) - @medjedtxm
- PingCastle import from review of 428010a - ([79d6497](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/79d6497cd14ee0768d4709a57e8c7116d084dd2d)) - @medjedtxm
- an AD CS read that saw no published template is partial - ([ae20eb3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ae20eb3a9c42c4420256c0e02fb13e623cdd141d)) - @medjedtxm
- Locksmith import takes when it ran from the person importing it - ([62918bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/62918bbf520ffb3e7e9e3a1696c99cf9719589c7)) - @medjedtxm
- PingCastle dates with any fraction length on Python 3.10 - ([845469d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/845469d2bbccb80433aacda708bfe4344671f3c7)) - @medjedtxm
- Locksmith run id carries the time again - ([bbd51f0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bbd51f0eec47b5a1fd3f62238b16d99b94adda97)) - @medjedtxm
- an Enrollment Services container the scan account cannot see is an error - ([cb544bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cb544bbd0c6286c536afa8dad0138f186453499d)) - @medjedtxm
- a blocked SharpHound is reported as such; collection_dir - ([7bbdde4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7bbdde4a17ccf6f0e9e5282089108cacf87dc93c)) - @medjedtxm
- BloodHound review of 3f2976c..c556992 - ([8cb1034](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8cb10343cfb5ac2d6cf1fd644db900cf3c58fc21)) - @medjedtxm
- BloodHound collections bound to the graph and rebuilt - ([2998820](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2998820587fd92c68fc9784011b780e008d76d3e)) - @medjedtxm
- BloodHound collection read as BloodHound reads it; query policy - ([8929e78](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8929e7885fd92f0d9ae9ce5b9a5468e7217213ea)) - @medjedtxm
- BloodHound ingest paths and legitimate output from review of 8929e78 - ([2d8040a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2d8040a2868dc022782a11b4f8f8b7e896908e9e)) - @medjedtxm
- NtlmSessions is not DCOnly data either - ([9131bd3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9131bd3a170d2ffe2c1b7dbf39f67c4e65759984)) - @medjedtxm
- one-pass query tokenising and collection checks from review of 2d8040a - ([825d6fa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/825d6fa33531f1edb95e586a4d855dc3edb86b28)) - @medjedtxm
- refuse \u escapes in BloodHound queries; the configuration root - ([c206000](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c20600022f99fef6cb08cac1f38576d0fb5a3f47)) - @medjedtxm
- keywords next to a quoted name or a digit in BloodHound queries - ([940baa0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/940baa0308905c5be8dbe88fec614e5efe09191f)) - @medjedtxm
- read BloodHound queries as tokens, as Neo4j's lexer does - ([af752b3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/af752b398433239b24f535630f3a5911ce9d7184)) - @medjedtxm
- only the string escapes every Cypher parser reads alike - ([067d099](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/067d09947e02296f66d7c862f10e3c7c10149a69)) - @medjedtxm
- Windows paths in BloodHound queries; a number right after a dot - ([1bf6cde](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1bf6cdedbfee6ff07978a36feba276b6c014f87c)) - @medjedtxm
- say to write 0.5 when a BloodHound query has .5 - ([531fba0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/531fba0c8a2adab26756af7ebfddc12687addf0a)) - @medjedtxm
- setup.sh checks a bundle before installing anything (review of 1149ef3) - ([77dfabc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/77dfabcf6f52e7478fdf5262f2ec0068ca7df075)) - @medjedtxm
- setup.sh runs Python isolated (review of 71a9fae) - ([406970f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/406970f0ab942b31183c81f453261479e68fa4b6)) - @medjedtxm
- setup.sh never reuses an environment as it stands (review of 406970f) - ([50f3ecd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/50f3ecd6be8e5bd03a6aeae6d0b164d082f1a81e)) - @medjedtxm
- posture's own Python children run isolated; venv path hardening - ([7a965ab](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7a965abeaec121f5a64858b3d927c4300b13f8f5)) - @medjedtxm
- setup.sh with no absolute PATH entry; never empty a non-environment - ([fee3d82](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fee3d82d19bd8d02862657add5eff13a477d0be8)) - @medjedtxm
- setup.sh compares resolved paths; / and unreadable directories - ([175f463](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/175f463b3716cec37ec37dcf3d5868affb3a42cc)) - @medjedtxm
- bundle data imports: dated, complete, clean refusals (review of 87fa877) - ([84fe367](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/84fe3676fc3661a94178ace370dcc7f1f63bd29e)) - @medjedtxm
- bundle data import: zlib errors, any failure ledgered, amended feeds (review of 84fe367) - ([dce535c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dce535c50d1b0b781bff4fa9031d294c23e52619)) - @medjedtxm
- bundle data swap with linked caches; equal-time replay (review of dce535c) - ([952b30a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/952b30a5cea10a73e02117c93fd1d262149d5426)) - @medjedtxm
- bundle data: name a stranded copy; no future fetch times (review of 952b30a) - ([f1223a2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f1223a2d7bf6dfd7cd251e5d1ec681226115c30e)) - @medjedtxm
- EE image archives hold one image, tagged only with posture's name (review of 0af0160) - ([2446c05](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2446c05e5ab69a6b4ec7a4cc6ec96c413f98e456)) - @medjedtxm
- load a rebuilt archive of the one image, nothing else (review of 2446c05) - ([722a320](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/722a320b37863dfcfd982ec3624ebf5b94129037)) - @medjedtxm
- linear archive and SHA256SUMS scans; layer names checked (review of 722a320) - ([b20ea6e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b20ea6e3f0683322acecc42c992d23a39dd5b9e6)) - @medjedtxm
- Semaphore runs refuse a drifted project; tasks never left unwatched (review of 38b3168) - ([99ad274](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/99ad274173926a1fb5a7e9110373121fdefefef8)) - @medjedtxm
- the drift check covers branches, build settings and vault passwords (review of 99ad274) - ([3d54bc5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3d54bc57f7a3f97870a19533e337eb968cf1055b)) - @medjedtxm
- sync sends a null working directory; runner_tag compared (review of 3d54bc5) - ([17022cd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/17022cd5443f0e420e3929b8f83dad475ce6b4ab)) - @medjedtxm
- Semaphore drift: every field compared, from each object's own GET (review of 17022cd) - ([989d5ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/989d5ea5b1dce8930765e15f69b850a72ce7e8ec)) - @medjedtxm
- Semaphore runs check key types and their own inventory last (review of 989d5ea) - ([8647276](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/864727607f7afe741dc8c6632350d128db57b669)) - @medjedtxm
- jump hosts reach IPv6 targets; a name's zone suffix beats DNS (review of 3a43a8d) - ([2ca715a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2ca715a742451558fdcab0f5ef816a9ba80f1793)) - @medjedtxm
- exports stream, refuse to overwrite, ledger after delivery (review of 714f7a7) - ([d5d4105](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d5d41052e27e093bdbf4c2353c678ee65fcde28a)) - @medjedtxm
- webhooks: most severe changes listed, one deliverer, bounded, skip and --now (review of 0fe27c0) - ([d279141](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d279141f6d60337e7b184f4dd1577d4e043e4f7a)) - @medjedtxm
- setup works on the team's home; purge and system mode refuse teams (review of 9736941) - ([5e02c5e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5e02c5eec7aeae1e519a08ee08f12c1bffaa640d)) - @medjedtxm
- bridge: host text quoted, hunts excuse only the controller's own events (review of bb15753) - ([37e51da](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/37e51da0b6a1689fcfa68ab615c2545fb0e8661e)) - @medjedtxm
- change tickets stay the only authority, and are re-read before every change - ([a8283ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a8283ac1122afd045bf738a634b03f3a5c6b9069)) - @medjedtxm
- a withdrawal is reported from the ticket's state, not its wording; the ticket lock closes on failure - ([a96b7b2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a96b7b2155ffeaddc9227a63b2242f1d2a9eb880)) - @medjedtxm
- VEX never widens past its statements; exception matching is fast; the approver sees the scope - ([8b5073c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8b5073c0cbe753ae46c53213bb0d428485f45b9f)) - @medjedtxm
- exception enforcement compares with the store's own rules and reads the ledger once - ([cb983ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cb983ea43f082cefb52c9901122bbdfe5fecc6d6)) - @medjedtxm
- imported AD guidance needs the tool's own importer; due dates for non-CVE findings; sort safety - ([492e141](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/492e1416fb5c3e410d9ef33d8d38f231816c1251)) - @medjedtxm
- triage reads what a compromised host could hide - ([239f229](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/239f229fa847bdb154f832c4e24e0b7838b04526)) - @medjedtxm
- triage second review: sudo tabs and host groups, cron launchers and scripts, unsearched homes - ([13a3085](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/13a3085781ac96487ea5daa124301d63796f8f34)) - @medjedtxm
- onboarding never writes in an account's home as root; scripts shown on every approval path - ([42580d9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/42580d99c328f38bd4a3ac1b52d9b4b9e3b3a7bc)) - @medjedtxm
- a failed step counts as failed even when Ansible leaves the flag out - ([64932ef](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/64932ef40716b2309686be6644b8d255ddbbfdf5)) - @medjedtxm
- third review: linear cron analysis, shell blocks, no system accounts, CA only on sshd -T - ([3d81254](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3d812540e446e89379db1345efae028776a4954e)) - @medjedtxm
- cron jobs behind a launcher before sh -c, flock/su -c, accounts checked first - ([63858f0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/63858f08950c00331e9d3c7b0659a54426c7500f)) - @medjedtxm
- su -s/script, env -S, flock long options, find -exec; -c only where it is a command - ([951cb27](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/951cb27a247a86cac780575a157286fd5cdbe185)) - @medjedtxm
- Trivy upstream: no network for remote modules, fixed-only, a cache per call - ([9e19cfd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9e19cfd6fc486af8fe4c4008327c0f27f85cfeaf)) - @medjedtxm
- cac environment check: manifest digest outside the tree, dirs and modes, base Python - ([6dab4ec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6dab4ecaabad6e3f8fb066b6145a8b438a2cdfcf)) - @medjedtxm
- Fleet upstream: token and binary read safely, strict URL, Trivy copy rechecked - ([cc9e165](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc9e165138948c4479bcb6c5f455c1795d1e2f42)) - @medjedtxm
- the binary check closes its descriptor on every path; fleet_url host and port checked - ([ffa4817](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ffa481708c8a2079145dd6c98bea21736bec18fa)) - @medjedtxm
- Windows updates: Microsoft's roots pinned, account and build checked, one locked install - ([5d9cba8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5d9cba882a050c22ca8e447d7acc7abed31de271)) - @medjedtxm
- Windows plans: apply and rings look up Windows hosts; plan views name the update - ([83b0629](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/83b06299b645fdcd7cea6a719582c0d52eb9a094)) - @medjedtxm
- a Windows apply runs with its own limits; stale update folders removed first - ([ac96d65](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ac96d658a2d2aec4d210518ca64b3b695dd91f4c)) - @medjedtxm
- the Windows update's chain is built with the certificates it carries - ([a0612be](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a0612be3ed4339065132851ae6d0d339d21cc8c3)) - @medjedtxm
- the update's certificates are read from its signed-cabinet block when Windows does not import them - ([7d32e56](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7d32e56d9cfbfb594900b772fd6bfaf3b2916b84)) - @medjedtxm
- the Windows update's chain must be sound; only stale update folders are removed - ([cfa518f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cfa518f67c15d5d77188ff78cf6d7bb674a0a423)) - @medjedtxm
- a Windows update is installed from its .cab packages (DISM refuses a .msu online) - ([64063f5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/64063f55b4fd29435e5a74c203db334a900b3fc5)) - @medjedtxm
- verify re-scans a Windows plan's hosts with the os_packages scan - ([ac933ee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ac933eef066a90a87894383aff0dcebfa405ec44)) - @medjedtxm
- one Microsoft signature check for the update and each package; partial installs reported - ([bc57ac0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bc57ac052c7ec9f9f8283904d334c654f1f25ce3)) - @medjedtxm
- the IR posture tools have CLI commands; Semaphore runs keep the runner's rules - ([038cc10](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/038cc10aab3ca326105eef572b2867f04968df73)) - @medjedtxm
- handoff input is checked before Elasticsearch is asked; no private plan names left - ([c785b5b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c785b5be9b855cb20f9330c597383a15d39cb507)) - @medjedtxm
- every path setting refuses ~name/; the last plan phase names go - ([1a7f9bf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1a7f9bf10d46077a6ba4d1b2289cc4173c42e810)) - @medjedtxm
- the remaining path settings refuse ~name/ too - ([4df9d61](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4df9d61c1a36276a131517319860ed33da33859c)) - @medjedtxm
- ~/ in a CA bundle is the operator's home; setup refuses ~name/ cleanly - ([1bca603](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1bca603fecef77b3629f2e116540461a2b2dc6e7)) - @medjedtxm
- setup answers refuse every ~name/, as posture.yaml does - ([69692d7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/69692d77d8d94f436d8507271057ac5bd57d4136)) - @medjedtxm
- ./~name/ is refused too; setup with no home directory is a config error - ([070c5ec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/070c5ecaae027326b5f25cd252568f58dbf2e7fe)) - @medjedtxm
- a child domain is not partial for want of the forest root's admin groups - ([fb4d4e2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fb4d4e2b527cba84d0deab4dcbb9d11589041541)) - @medjedtxm
- an empty forest-root value reads as the forest root (fails safe) - ([68763fa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/68763fa77a5703deffc658e13cb1ee7b172c2f95)) - @medjedtxm
- a BloodHound collection is checked in a memory-limited child process - ([c2d09ff](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c2d09ffa3802f658ee2b8a9f8988eaa4ab2a677e)) - @medjedtxm
- the BloodHound check's answer is bounded, not only the parse - ([e37acdd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e37acddf238cf1788a97cb0427e66e906ed965e9)) - @medjedtxm
- one host's BloodHound collection can never take the layer down - ([b52c9af](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b52c9af457b51b5f5c2c31b8090104844dbcf3eb)) - @medjedtxm
- a host's own output can no longer stop the BloodHound layer - ([88b8015](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/88b80156bb48200902baf6fb039bb58f1f3dbcb7)) - @medjedtxm
- only exact trust copies are dropped; a later round's failure keeps earlier rows - ([4e73ce6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4e73ce6002be0fbd932793eb66be07395715f907)) - @medjedtxm
- names posture checks are ASCII, so Python and BloodHound upper-case them alike - ([549c6bc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/549c6bc00908e50e6b609d397638006ba0a84f18)) - @medjedtxm
- what posture checks in a collection is exactly what BloodHound receives - ([a3d8a54](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a3d8a541fb624f4c3974905242ad901b6255fe67)) - @medjedtxm
- a child domain's collection leaves out the root's Enterprise DCs group - ([dd3bc07](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dd3bc07ee05bcc61ec36b57e3cfa017152645b78)) - @medjedtxm
- a real child-domain collection passes: the root's well-known groups are left out - ([2ea1bd7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2ea1bd7fab324688cdc11480be9fe3c1e2a1829c)) - @medjedtxm
- a VEX path that is a directory is refused, and its file is closed - ([bbd7967](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bbd79679ff9d54645d24b85b1ea7006cfe92c5f9)) - @medjedtxm
- a Match in an included sshd file ends with that file (as sshd -T reads it) - ([4804f46](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4804f467b166781a0b915506e139879c97ddc005)) - @medjedtxm
- every regular-file reader checks the type before fdopen (one helper) - ([2ec8d83](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2ec8d83efa0bc4fb11d0b7a74eba3d7e3ffd3a01)) - @medjedtxm
- the three readers 2ec8d83 missed use the regular-file helper too - ([3db1ffa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3db1ffaff4737ee998d8fe401e8ea999459e808f)) - @medjedtxm
- sshd includes are read within a line budget; keywords may hold digits - ([4f7944d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f7944dd2b5d45bc6f73c331277d5306ee88800c)) - @medjedtxm
- sshd reading is bounded by work, unread includes are gaps, no default on a partial read - ([587cda5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/587cda59879d3be943c908cf3230f082836d7fc3)) - @medjedtxm
- sshd Include read as glob(3) reads it; each file parsed once; collector gaps keep defaults out - ([cce9317](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cce93172bb4f5d7f3dc774ac45c8e8681d026025)) - @medjedtxm
- sshd_config read with OpenSSH's own word splitting and glob; Match all is for everyone - ([9b70336](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9b70336631a268d28e8187712a770b262e72d688)) - @medjedtxm
- sshd read exactly in a plain subset, a gap outside it; matching in linear time - ([6135172](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/61351722827b39fbc3a77908cc35c71e8985fa1b)) - @medjedtxm
- no crash on a stray drop-in; NEVERMATCH sticks; bounded glob; Match criteria; SUSE - ([0589449](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0589449bf15886cb6090f67c3f91a0bb706c2fed)) - @medjedtxm
- one host can neither stall nor stop triage; sshd read once a host, in its own module - ([0a4fe17](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0a4fe1766665e69a4c60259a5e6abd9ac3059f5d)) - @medjedtxm
- each host judged in its own process, bounded to 3 s and 512 MB - ([1543ef3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1543ef30bac8ceeecc2c6eda53fdb199d01189b3)) - @medjedtxm
- bound a host's judgement by processor time; a host with no process fails alone - ([0f18824](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0f188249ebd67b1627cf1c5f771d611bea5e9153)) - @medjedtxm
- local CI matrix environments live in the checkout, as posture setup expects [skip ci] - ([970145d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/970145de8259da8014a4f547a3ed3746d9bb64a0)) - @medjedtxm
- a host's processor time grows with what it sent; no process ends the run's forking - ([11a3e83](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/11a3e83e416a3b47777adf9af25deb1811fa2e98)) - @medjedtxm
- a host's processor time scales with its largest output, at most 21 s [skip ci] - ([c99f104](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c99f1046b58e1edfcdf3ab6c1f577731129b8e85)) - @medjedtxm
- apt plans read lines with several dependency notes [skip ci] - ([3717326](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/371732604df2785f56722b1434b0c89296c300ef)) - @medjedtxm
- the software inventory cannot break a scan or retire wrongly [skip ci] - ([de74ac7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/de74ac73700da72c7e1cbd87e31c299ba13c7b04)) - @medjedtxm
- application findings in their own batches; second review fixes [skip ci] - ([a3acc6e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a3acc6e330ec3cf10f1579cec0f02e7970606df7)) - @medjedtxm
- honest batch summaries; hold notes kept; ionice never blocks [skip ci] - ([7069f92](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7069f9238d3d5c91f451ef2ba6271ab704a02f9e)) - @medjedtxm
- one status rule for scan and rematch summaries [skip ci] - ([e55de58](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e55de58129788de513945693af29c1760bceb008)) - @medjedtxm
- judge sudo's own reading of its policy, not a second parser [skip ci] - ([a619047](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a619047817e802cae98a42a8902cff43a98d6e42)) - @medjedtxm
- package modes and sudo reading trust nothing a host says [skip ci] - ([c7a2d00](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c7a2d00f230a53ec56a514f2658bfa638952e073)) - @medjedtxm
- the autostart check looks up exactly what it needs and says every limit [skip ci] - ([0c00b75](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0c00b75d568fe9aac91229bfa490eb8a90168b30)) - @medjedtxm
- bounded lookup plans and every odd name or missing list a gap [skip ci] - ([0fd068c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0fd068cd2a1bad4a72fcbed273980776b92eb7d0)) - @medjedtxm
- one budget where references are made, and no host path can fake a line [skip ci] - ([4a64abd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4a64abd8718c6365776beb072c7ab179adf69525)) - @medjedtxm
- exact names, paths not there yet, and listeners tied by socket [skip ci] - ([9ef9b89](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9ef9b89c80d88e0de3ae36e1f09982acf5cf3802)) - @medjedtxm
- scripts read as the shell reads them, and no code hidden behind options [skip ci] - ([286df10](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/286df10f2e6266ae2c579a3003f04c700db267fc)) - @medjedtxm
- scripts read as the shell reads them, in bash's dialect and dash's [skip ci] - ([5b9008b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5b9008b8a38d11ba928e4ba746fdf26535641b61)) - @medjedtxm
- the shell reading bounded, and no command hidden behind descriptors, cron input or variables [skip ci] - ([35c1b41](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/35c1b41aa9b83248f977f294bb474b242ef0cd82)) - @medjedtxm
- what the shell reading cannot be sure of is said, never guessed, within one budget per entry [skip ci] - ([7bdf50d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7bdf50d6bc7c5f65dfba98e3b7fd912c3e278968)) - @medjedtxm
- every value, folder and PATH a script may use, in bounded time [skip ci] - ([5b9b78d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5b9b78dc496a2a79e2255ed8b2812ce14cdcab2c)) - @medjedtxm
- eleventh review: root prefixes in one pass, builtin names found through launchers, bounded state [skip ci] - ([d3a113a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d3a113a3eac96a9a87c9cd6d5390eb0bf9e50c56)) - @medjedtxm
- packages Syft records with only a CPE (WordPress plugins) are matched [skip ci] - ([8743a12](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8743a122cbabbe49d7ee0927d364b59dc15332bf)) - @medjedtxm
- pfSense rules read as filter.inc reads them; facts in any shape never raise [skip ci] - ([955219a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/955219a200264ce8750b62e48a22ee88854ca0f8)) - @medjedtxm
- pfSense hashes tried only in the formats pfSense writes; full port ranges and floating any judged [skip ci] - ([b23c3a9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b23c3a9a1956c5b0ed73e1303ef6ae7249bfe556)) - @medjedtxm
- trust-logins review: no crash on odd lines or digits, bounded stacks, said limits [skip ci] - ([822f613](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/822f6135d0fe7929a05a042e48e92d128ee89203)) - @medjedtxm
- annotate the shared PAM reading state for mypy [skip ci] - ([7730460](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/773046071e2eadabdb0718012a6705a0f41a20a8)) - @medjedtxm
- trust-logins re-review: files expanded once, readers per path, jumps up to INT_MAX [skip ci] - ([db91e15](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/db91e156822fdb3deb273c24432a726455864860)) - @medjedtxm
- PAM jumps stored normalised, the expansion cache neutral to the budgets, trust readers per file [skip ci] - ([3a60bf4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3a60bf4b6edd522bb5d50f81d03944f6d89b1b6f)) - @medjedtxm
- judge's readers are tuples in its annotation too [skip ci] - ([f61352b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f61352b2822fcf5c9bb18a61c99d62e446a8b5fa)) - @medjedtxm
- five more ways to hide a command from the autostart reader [skip ci] - ([10bc9fa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/10bc9faa0e5b8cc7f2ce5fb423163182207d6c63)) - @medjedtxm
- past a launcher, command still runs its program (RHEL ships it as a wrapper) [skip ci] - ([bf5a1a7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bf5a1a79f7562c6c6703f4fc54968331bf37bce0)) - @medjedtxm
- launchers that hand their words to a shell make exec and builtin the shell's own again [skip ci] - ([2153b0a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2153b0aa5644ad0d6506ca6fc089230d00639229)) - @medjedtxm
- sudo's --shell by any prefix getopt takes, option clusters letter by letter [skip ci] - ([14310a3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/14310a3349c933c63907aea995587a6f87214ba6)) - @medjedtxm
- watch's -d and -q as procps-ng reads them [skip ci] - ([bd43aa4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bd43aa42ad6c56b20ce281d2a0c4da625a8189d5)) - @medjedtxm
- no apostrophe in the Windows OS collector's free-form text; every free-form Windows command is split as Ansible splits it [skip ci] - ([c99049e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c99049e1ce479353a73dd86ff896381893bc560d)) - @medjedtxm
- SQL Server lines by Microsoft's own names, the highest fix of the newest release, Windows-only patch plans [skip ci] - ([4e83940](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4e8394040017df37e61cda2deb204a4e7ca0837d)) - @medjedtxm
- annotate the parser's rows for mypy [skip ci] - ([680034f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/680034f201914936e595ff545dcbcb5fe8e0e2c3)) - @medjedtxm
- a GDR instance newer than the data stays on the GDR line; SQL findings keep one name [skip ci] - ([5796c20](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5796c20deeca3dbf160b9ca561a34f8d98afd4fe)) - @medjedtxm
- a port the version scan cannot name is named by nmap's own port registry [skip ci] - ([ce86397](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ce863970d0d1ddf5922bc0299aa7396418444ff3)) - @medjedtxm
- a service named only by nmap's port registry is a low guess [skip ci] - ([7bbf9fb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7bbf9fbd56360f124bdd73bb08249724a5f67a48)) - @medjedtxm
- review follow-ups: posture's own errors through the host guard, values after a cluster, refused nmap names [skip ci] - ([755bf90](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/755bf90048883c92c88532e9aeee00e9b4216c8d)) - @medjedtxm
- a service's Exec line split only at its start; the integrity log under posture's logger [skip ci] - ([7eb4c78](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7eb4c78a92edac19df6b7edd3923bd06b02855d5)) - @medjedtxm
- a service's first word read in one pass with shlex's own rules [skip ci] - ([98810fc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98810fc23a8ea5559d8eea063acc75a795a71ef5)) - @medjedtxm
- launchers read through as an addition; main's reading of every command is kept [skip ci] - ([9fd883c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9fd883c3dbd4338081166fa0a6737a76ce1446ef)) - @medjedtxm
- runuser's -c read as code only in its su form [skip ci] - ([d07ebe4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d07ebe4767837fd5481c4dd22b2aa38cb2ef777b)) - @medjedtxm
- pfSense read as filter.inc and auth.inc have it: ports, aliases, floating values, types, admins, expiry [skip ci] - ([f336f1f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f336f1f9e5acb2662db816a0d974dc2a0625db4a)) - @medjedtxm
- pfSense ports as filter.inc's rule check has them; expired uid 0 still reported; alias text capped [skip ci] - ([3e44aac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3e44aacd1613bdfdade92c0f00638cb3c9f93be6)) - @medjedtxm
- the pfSense reader runs on PHP 7.3 and 7.4 again; the crypt clock starts at the accounts [skip ci] - ([53e3f3a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/53e3f3aa4d980af7f2e26a9e1952abf57b4cae45)) - @medjedtxm
- Windows autostart as seen on stock Server 2022 and 2025 [skip ci] - ([ec0dec3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ec0dec3b28010c3957547ecfaf5896f7ce4363da)) - @medjedtxm
- Windows autostart review: bounded planning, task cache bounds said, held files, profiler switches [skip ci] - ([9a97347](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a9734773fce264d190024405cb9bed3b13cf012)) - @medjedtxm
- a WMI consumer's template is its executable's command line; held descriptors and folders [skip ci] - ([c8ea664](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c8ea664297788daffcc488e7188079c17044d0c8)) - @medjedtxm
- a WMI consumer read both ways (cmd /c batch files), held folders keyed by their findings [skip ci] - ([64d59e7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/64d59e7f15506f098a43cfaaefad1d37e5330274)) - @medjedtxm
- .ps1 paths in one pass, one environment value per name, WMI templates read as their programs read them [skip ci] - ([858529c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/858529c021d530727a0838f85a73896d3a170847)) - @medjedtxm
- environment expansion bounded to a command line; overlong paths said; PowerShell 5.1's first operand read as a command [skip ci] - ([cfc1d92](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cfc1d92d6c6481d3e61f61d9d71052e2afb984d8)) - @medjedtxm
- Windows command lines expanded once; every path bounded where it leaves the reader; the PATH search once per host [skip ci] - ([2c6d00c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2c6d00c0a5f1b785d02685507cfdc60d4023abab)) - @medjedtxm
- the Windows judge counts paths as the plan does and judges every entry's own key [skip ci] - ([83c2384](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/83c2384b5c056c00ee57e2a8699ba5c01c305bd8)) - @medjedtxm
- past the plan's cut, a target already looked up is still judged [skip ci] - ([f286f7d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f286f7dc7b007cfe7c3dd688f2776ccc0cde41cf)) - @medjedtxm
- CPE-only packages named as Syft recorded them; non-ASCII names keep their path; UNKNOWN versions left out [skip ci] - ([b556571](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b556571a8e2b9f5c21d36d88f77df606ca2a81eb)) - @medjedtxm
- a CPE-only package without a location is named as Syft recorded it too [skip ci] - ([3c48efa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3c48efa67247294c3cf14818f8b4a5bac4213ed9)) - @medjedtxm
- start's title found anywhere among its switches; glued /D values, /MACHINE, start/min and call start read [skip ci] - ([f3629ba](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f3629baf5c2eccb33fd02de0a9d43d85e52a2a7d)) - @medjedtxm
- cmd's /c and its separators found in linear time [skip ci] - ([75b8834](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/75b883457c9cd67ce0e3e63d70c824926501507a)) - @medjedtxm
- Linux host fixes never act on a swapped file, never cut posture's own way in [skip ci] - ([8665b97](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8665b97c660146bdb7e9a27dc322af9b3c31928b)) - @medjedtxm
- Windows host fixes: ASCII scripts, nothing beyond the stated change, undo only what was done [skip ci] - ([11bb531](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/11bb53189b5c4c33cfa5141b4361f955a887ed64)) - @medjedtxm
- pfSense fixes: the rule still found there, by its tracker, undo only what was done [skip ci] - ([16ad432](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/16ad432780e618327b95fc7a986791da722e2c93)) - @medjedtxm
- Linux host fixes move only inside the folder checked, keep every password login [skip ci] - ([5e8225f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5e8225fd24745a853ee683fc33e4565c7872e984)) - @medjedtxm
- Windows host fixes: a replaced program put back, a file held from hash to move [skip ci] - ([08256a0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/08256a08c9cf03b3b2bed714f00ae76c4cfa86c1)) - @medjedtxm
- pfSense fixes never cut posture's own way in; receipts before changes [skip ci] - ([97e34a3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/97e34a317739e9d92ab6f4f728aca729511c7079)) - @medjedtxm
- PAM edits keep every password login: each password module judged on its own [skip ci] - ([e499332](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e499332568c393bf003a0adf8ef073b572cbf8c2)) - @medjedtxm
- Windows quarantine pins its folder both ways; folders made closed; .bat fixed [skip ci] - ([cf9ff91](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cf9ff91c42ea233af752aa8ac5c6052c8dbddb00)) - @medjedtxm
- pfSense finds its SSH session past sudo; a VPN session is never cut [skip ci] - ([39fc2db](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/39fc2dbf3fbc5dcf9abdf49b53d77283b8963c65)) - @medjedtxm
- Linux PAM edits keep every jump; caps by name; reinstall when a version is gone [skip ci] - ([5e8e678](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5e8e678c6e4ddcf7f6ca2ddbd5ae9322d375b005)) - @medjedtxm
- Windows undo trusts only its own records; an entry changed only if Windows reaches the file [skip ci] - ([55bbac5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/55bbac55af05a0a33d7d17db3fdd2f38dadfb18a)) - @medjedtxm
- pfSense: only an assigned, non-tunnel interface is not posture's way in [skip ci] - ([b27c4dd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b27c4dd47523030bae54c5f69c68fca5ca6f9d11)) - @medjedtxm
- Windows planner: the entry index's type; the test uses the Run key constant [skip ci] - ([9668dfd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9668dfd7218e8e6afe3f24396d66c3fd500b64f4)) - @medjedtxm
- PAM module edits never empty a service's account or session stack [skip ci] - ([dbf798e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dbf798e2a28ad1beaf26592f06e54bf2b8ccfd0e)) - @medjedtxm
- Windows writes only DACLs; the undo re-reads inheritance in the file's own folder [skip ci] - ([5196c4d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5196c4d133801fe3d6f39ec07361aba4e68bd1fa)) - @medjedtxm
- PAM module edits judge account, session and password stacks as libpam runs them [skip ci] - ([e52d761](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e52d761b2442d0beff41d640aeaa437e91ca8e72)) - @medjedtxm
- Windows keeps the program of one account's own logon shell [skip ci] - ([bacaf45](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bacaf4513ee94eb50c28595adddfa60247d1278b)) - @medjedtxm
- PAM module edits: non-auth lines only when optional; directory modules judged one by one [skip ci] - ([c34a8e0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c34a8e0f6b62e58eb710ba74c2d2965591cce0fe)) - @medjedtxm
- Windows: an account's own shell value never shields a program another entry starts [skip ci] - ([5b0abfb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5b0abfbb28cd1812223cfd349ac3a38884bb1684)) - @medjedtxm
- Windows: a kept program Windows protects is still put back in place [skip ci] - ([40bcfc6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/40bcfc6ab5bafcbd8c7e3ac236de5d2a6528e6cc)) - @medjedtxm
- PAM module edits: a changed non-auth stack must pass with unknown modules doing nothing [skip ci] - ([849e932](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/849e932f9642b5ca3ac2fa3992964a8c0414e726)) - @medjedtxm
- PAM edits judge a changed stack per account; the reinstall fallback upgrades [skip ci] - ([1dd97fd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1dd97fd608124084e5cd2694323f6032a6dae9cc)) - @medjedtxm
- the plan says a fallback upgrade may upgrade the package's dependencies too [skip ci] - ([3e2dbee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3e2dbeed90abffc05309638f21eb8d7e619ad49f)) - @medjedtxm
- the reinstall fallback runs when apt says the version cannot be downloaded, whatever its exit code [skip ci] - ([176d7a2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/176d7a22e6f81a023868b1dead643678755226d4)) - @medjedtxm
- on a domain controller the audit run's files are checked as the administrator [skip ci] - ([11a9ae6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/11a9ae62787ed36591752bc708ea351e2fa67277)) - @medjedtxm
- the audit run's paths are checked as the audit identity only; an empty plan is complete [skip ci] - ([6568120](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6568120b91799e7adfc8b579649a216c866cdcd5)) - @medjedtxm
- a host nmap's timeout ended closes nothing; Lynis without root closes what its tests cover [skip ci] - ([77697a3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/77697a3c5b44dca26214df3d0fc31c9730be100c)) - @medjedtxm
- a Lynis finding a root run raised closes only from a root run [skip ci] - ([fab8f20](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fab8f20fde3b07d5a8d656f6af690d1892d32460)) - @medjedtxm
- Lynis without root carries forward what it cannot judge and closes the rest [skip ci] - ([6fe38d2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6fe38d27e65b55506b4640171c98087e1d2dbc68)) - @medjedtxm
- a root Lynis finding stays a root run's; carried findings say so; the scan's expected time is logged [skip ci] - ([e88743c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e88743cb1a55b67a26147f961148a5b43f80fe68)) - @medjedtxm
- a root Lynis finding stays a root run's only when it stands for several objects [skip ci] - ([e91a325](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e91a325acb903f622d13d673e093234e447eb14b)) - @medjedtxm
- a root Lynis finding passes to runs without root only when they report exactly the same [skip ci] - ([c5b4d4c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c5b4d4c72cfd9a8746f2d6026057b0b41396c1ac)) - @medjedtxm
- Lynis reads a stored finding's title and advice where the store keeps them [skip ci] - ([35ef911](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/35ef9117e7be765672161d5da5f74c527c1e1c85)) - @medjedtxm
- a Lynis finding that stays a root run's keeps the root run's title [skip ci] - ([0876694](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0876694a2597b69450e4b4b2d1bccc91efc4036a)) - @medjedtxm
- Windows never narrows a folder only for programs that move out of it [skip ci] - ([8aa4a44](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8aa4a44a7dda8adc652eccf9ec5dee18f84f7693)) - @medjedtxm
- Windows never narrows a folder every user may write by design [skip ci] - ([3a3d88d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3a3d88d14074553a381af60a3dfef11c4e1fcbef)) - @medjedtxm
- a shared folder in the machine PATH is named as such; Public\Desktop stays fixable [skip ci] - ([c172c63](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c172c632d25807fa7cdd2ebed1118ae22ac177c0)) - @medjedtxm
- a Windows task is disabled in its own folder, not reported gone [skip ci] - ([303a1b2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/303a1b2b824d72e651a1ce383e61cae5c26e5568)) - @medjedtxm
- the approver sees which task a plan disables; no guessing a task's folder [skip ci] - ([8ba766b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8ba766b1b6eb2ec4ad7d06a069f5cb95cf4360c8)) - @medjedtxm
- the approver is told a Windows fix is PowerShell, not bash [skip ci] - ([0dbd42f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0dbd42f01d1848a147801f979f0317326b431ae8)) - @medjedtxm
- an onboarding plan shows as a table; approvers see Windows and pfSense scripts [skip ci] - ([e4940ff](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e4940ff56b4613e928079634361e44b37c1a913f)) - @medjedtxm
- stdio MCP servers log to stderr, not stdout or the terminal [skip ci] - ([7c9a6a1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7c9a6a1b28ed3318413259a8addad7eea7795186)) - @Your Name
- address review of the detection rules [skip ci] - ([d36be0d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d36be0db53928cb92bb82a1f424acd4707c2f254)) - @Your Name
- close rsync false-all-clear and inverted hosts-deny from branch review [skip ci] - ([758635c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/758635c98e4fa049914f45fee34307fa441f4a0e)) - @Your Name
- guard quickstart validity-days input; test apply-path namespace + real scope parse [skip ci] - ([502bb35](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/502bb35318f0f80794b77eb6264c2a523fb63813)) - @Your Name
- XML strips XML-invalid control chars; HTML normalises severity (pre-merge review) [skip ci] - ([ea3c3bd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ea3c3bd570778a7e88e595520626920f99a8f18c)) - @Your Name
- fingerprint() returns '' when ssh-keygen is unavailable (display-only, never breaks the request) [skip ci] - ([64dfdc3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/64dfdc3c1317103d5075584201de5dff262e3336)) - @Your Name
- quarantine scrubs a dangling /etc/ld.so.preload line (undo restores it) [skip ci] - ([ec7c469](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ec7c4691a197aabf11c9c15422cc136dee4c24e9)) - @Your Name
- scrub works for a single-line preload; undo restores per-line (review HIGH+MEDIUM) [skip ci] - ([c9faa62](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c9faa62273c5da67f08f31f9f71225dbd9a83ed0)) - @Your Name
- HTML report header no longer overlaps the first row (drop broken sticky header; toolbar stays docked) [skip ci] - ([a356dd8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a356dd8a96ab08b785610534db3f8e47f38b3002)) - @Your Name
- next-steps reminder reads the home setup used, with accurate advice [skip ci] - ([b427d83](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b427d839af16f258290cb8c19ff4e5527386fa53)) - @Your Name
- next-steps re-run command reaches the same home; merge hint for posture.yaml.new [skip ci] - ([457828d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/457828d2ea2acbf7ada82b43978aa84bb1748a2b)) - @Your Name
- mcp-clients never prints secrets, keeps entries on failure [skip ci] - ([9366e53](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9366e53ff39ce02bb0a6766ccc8ff01ce974e659)) - @Your Name
- posture removes an extra user id 0 account (opt-in) instead of locking it [skip ci] - ([a763604](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a763604933dbb83910537954f80d66d105fb5e32)) - @Your Name
- uid0 removal keeps SELinux labels, skips duplicate names, survives halfway steps [skip ci] - ([978fd05](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/978fd05327a79b1e851ee45c81a05bb41b39257c)) - @Your Name
- posture keeps a file's SELinux label when it edits or puts it back [skip ci] - ([9fa69e4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9fa69e4893b1a7eb8f9c49aa303c7b1453914268)) - @Your Name
- MCP server and reports make every hunt use ATT&CK, Pyramid of Pain and Diamond Model (#66) [skip ci] - ([14a896f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/14a896fd3b46320b53d6a6e95200a68cecb47548)) - @Thomas M

### 🚜 Refactor

- holds.identifies: does an IR-named host match an inventory host (shared with handoffs) - ([72bfd55](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/72bfd559a5622b349ca10f2cde1ad4417f0b7c2b)) - @medjedtxm

### 📚 Documentation

- update CHANGELOG.md for v0.6.0 - ([a38641b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a38641b393d30130a0e71115c610c3a059601e3c)) - @github-actions[bot]
- add CLI-MCP parity implementation plan - ([a90e95b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a90e95b8f36a2c4f5a38a7c1825814328d001261)) - @medjedtxm
- posture user guide; no references to private design notes - ([0675a2c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0675a2c020e2c2e87282811d21a1e26638818029)) - @medjedtxm
- how setup.sh treats an existing environment - ([c886a1e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c886a1e7ac19620e3ea31fc65c4a5a9ad8447985)) - @medjedtxm
- how setup loads a bundle's execution-environment image - ([5c5a685](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5c5a6853aa61467daf1d8105ac7dadd97b4460f2)) - @medjedtxm
- air-gapped sites: every source from internal mirrors (tested on a network with no route out) - ([845a0d2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/845a0d2f46799fc93f680f5e9b053b26b6d37f6d)) - @medjedtxm
- every selector help names handoff:<id> (the hosts an IR handoff names) - ([0320dd8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0320dd868131198b89dbcb8245ea1e5f3497e502)) - @medjedtxm
- Locksmith re-import behaviour stated as it is; the AD CS group set and partial reasons in full - ([9e03710](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9e03710701d92913ed51b5dba7ddc5c428b82e3b)) - @medjedtxm
- plain names for the triage layer and for team homes [skip ci] - ([8c6dca7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8c6dca7ba3ef959a2882bee2be915b75d87d83c9)) - @medjedtxm
- SQL Server's line rule in the module docstring; tests for a CU-only major and both parser orders [skip ci] - ([3bcdd3c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3bcdd3cdc28a00101f1a553a81b1730dc216ac69)) - @medjedtxm
- a major with only one line in the data puts every instance on it; the CU-only test pins the name [skip ci] - ([d73a36c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d73a36c1c7c7b88704cf142825d9a8c1eb6a8f9c)) - @medjedtxm
- the autostart reader's known limit, in the user guide [skip ci] - ([99e334b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/99e334b902bfffe506e780faab1e0a2e37a7c33a)) - @medjedtxm
- the known limit says what watch reads, and that the cron folders are read [skip ci] - ([201d229](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/201d229ddd5588b67bacdf5efafd66b7db973b48)) - @medjedtxm
- posture fixes: what each platform's fix checks, and what it leaves to a person [skip ci] - ([a53b457](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a53b4574762e95832d265a17affa9b74db3e5f1b)) - @medjedtxm
- posture fixes: round-3 safety rules (sessions through tunnels, PAM logins, quarantine pins) [skip ci] - ([12e5fb6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/12e5fb645c7a5acaa58f18ae38d502839f3664b3)) - @medjedtxm
- posture fixes: PAM stacks read as libpam runs them, reinstall fallback, Windows DACL-only writes [skip ci] - ([75128a0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/75128a0d5e545ad461ca844c0e01e8470ab54a3c)) - @medjedtxm
- document posture quickstart in README and POSTURE.md [skip ci] - ([edc9462](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/edc94625492e698ed1a9a217681218335d84cd84)) - @Your Name
- CrowdSentinel + Posture architecture diagram in the README [skip ci] - ([24c7b29](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/24c7b29c78854eb4d8baf2e30b249b063242186f)) - @Your Name
- correct the architecture diagram's claims [skip ci] - ([fe0542c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fe0542cd3ea5378f9f0574fbabb6747cf29351fb)) - @Your Name
- diagram wording from the second review [skip ci] - ([eb01e61](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/eb01e61232ae911199120dba369ba50e4a771390)) - @Your Name
- README architecture diagram uses public raw URL so PyPI render resolves [skip ci] - ([9790e3c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9790e3cecff913049d982750d236ed04e1385381)) - @Your Name
- update CHANGELOG.md for v0.7.0 [skip ci] - ([7b8c1be](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7b8c1bef585e550c060215e116e68aa1d3ea0dcb)) - @Your Name

### ⚡ Performance

- integrity lookups in one host-side loop; 10 hosts at once by default - ([8fb66c0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8fb66c015dbb32a7c4916a9ed1a138889ea93620)) - @medjedtxm

### 🧪 Testing

- posture P1 acceptance harness, plan §16.9 setup scenarios on controller platforms - ([b5b564b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b5b564bb8321bf54f8d14e662b27d5f4bdc0f4f6)) - @medjedtxm
- acceptance harness removes a platform container that failed to start - ([97afc10](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/97afc10ebb74ebc72944ed0e75e903e3af4c5256)) - @medjedtxm
- pick the noisy caller's request, not whichever id sorts first - ([82c3620](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/82c362059cb4b21c8a620de2a5dfd6ea67433476)) - @medjedtxm
- playbook and MCP tool inventories name the BloodHound additions - ([7351150](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/73511508a6f5b4b372a2d41d2bed2290264b78f1)) - @medjedtxm
- the saved image archive is readable like the bundle's other files - ([c2084a1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c2084a18e20d08a9b242575b3a80294b2e9c25fd)) - @medjedtxm
- documentation addresses in the segment overlap test (boundaries test) - ([226f577](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/226f57785952293b30a7dabfa7d8452264fad49f)) - @medjedtxm
- worker-unit stubs take the unit name (per-tenant worker, 5e02c5e) - ([210674b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/210674b41900cf0714300528bc80f73d767832ac)) - @medjedtxm
- mapping propagation sends nothing without a write index (bridge, bb15753) - ([694e282](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/694e282970ad2ab29f5135f3530648e5d83ee04f)) - @medjedtxm
- triage tests use documentation addresses; the built-in playbook list names collect_triage.yml - ([790368e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/790368e6e59f36c9474ce7a8bf5b35171368f5fd)) - @medjedtxm
- other suites follow the trivy-mcp lock entry and the upstream call signature - ([6ee1e77](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6ee1e77d5abd6d75db063df1548dc96323cf6bbc)) - @medjedtxm
- the Windows install step's order and checks - ([1d7cb78](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d7cb7865caef899a8dd1cee0f2288d2e7170c31)) - @medjedtxm
- direct tests for the 42 functions CI's policy named - ([c7193b9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c7193b9264d15278cac8c535c0f0d1b8aded8ad2)) - @medjedtxm
- SshdConfig's spend and directive named by direct tests (CI policy) - ([548bc86](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/548bc8642bd88ca7fe99689893da74518df01ded)) - @medjedtxm
- the plugin's Syft id is not a secret [skip ci] - ([2e1d815](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2e1d815c97c1ee50986a99149a14f093f77c92ed)) - @medjedtxm
- the pfSense collector check tells a shell redirection from PHP's own closing tag [skip ci] - ([1d9248d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d9248d94d592bee6bf35995bd71c308b00ad2b0)) - @medjedtxm
- the pfSense fixture's forward target is a documentation address [skip ci] - ([c155918](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c1559189293a92a2d957672771d8a138777b2f1f)) - @medjedtxm
- the Updater service key is a registry path, not a secret [skip ci] - ([63f2500](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/63f25004013145ee2d4bd34992e19b7ca8e0c9a1)) - @medjedtxm
- prove the SELinux label is set before the move, and a refused label fails cleanly [skip ci] - ([213ee14](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/213ee1414206fb6075da10c390ffc86304cc1670)) - @Your Name

### ⚙️ Miscellaneous Tasks

- **(release)** v0.7.0 — posture + IR MCP, pre-commit enabled, scanners bumped [skip ci] - ([6aaf0f8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6aaf0f81beeb0c2724761c2e478b50d07fdb547d)) - @Your Name
- posture static checks (ansible-lint, PSScriptAnalyzer, shellcheck); review fixes - ([d79ae95](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d79ae95fc444084dded0009bb396b79823db0b0b)) - @medjedtxm
- test matrix as the coverage job runs it, with a timeout and hang stacks - ([e11ea35](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e11ea35f0c04bdac3f7859918493b50c1149e63b)) - @medjedtxm
- the SharpHound CE download checksum is a pin, not a secret (secrets baseline) - ([a9a63c4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a9a63c45761b66c3f241b49ae8b2fc241f887008)) - @medjedtxm
- mark the SharpHound checksum audited (is_secret: false), as the other pins are - ([5520766](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5520766f1e2b4bd3004dba4ebff8bafe78b8085f)) - @medjedtxm
- audited non-secrets of #28 in the secrets baseline - ([4658376](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4658376295d2a887263a81dfeb0d3df75aeb8657)) - @medjedtxm
- secrets baseline line numbers follow the files (no entry added or removed) - ([cc550d8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc550d8e7a0f40b13cac49d99bb23e3bb42efc94)) - @medjedtxm
- audited test dummies in the secrets baseline, so the local hook passes - ([d244c9b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d244c9b5893fc6c64848f4008b39399dd9a9442e)) - @medjedtxm
- a moved triage.py line in the secrets baseline (local hook) - ([f8efb00](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f8efb000ed18a9cf73a91193cf5ac30d9d270237)) - @medjedtxm
- scripts/ci/local_ci.sh runs every CI job on this machine - ([60d408f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/60d408f63aeea81a41a4848e06090e6988938798)) - @medjedtxm
- the local type check and PSScriptAnalyzer really run - ([4d96524](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4d965246105b7b709b3c546e4ed9216a598574fd)) - @medjedtxm
- local_ci.sh fixes from its review - ([cadf75e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cadf75e1bbaf0008c9a170554c1e0cd87bf8ede4)) - @medjedtxm
- one local CI matrix run at a time per checkout; secrets skip every venv [skip ci] - ([c90096d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c90096d7bec8f6fef2ebe329136cefb83c714fca)) - @medjedtxm
- type, complexity, dead-code and playbook-shell checks for posture [skip ci] - ([68461de](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/68461de1ad3340eb1689162028311ff9e00210f9)) - @medjedtxm
- mark two secret-scanner false positives in the Windows autostart files [skip ci] - ([96bac86](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/96bac868290d58b2251b06ef28b2bb9c48295cd7)) - @medjedtxm

### ◀️ Revert

- **(investigation-skill)** restore pre-PR-66 workflow with kill-chain tools as mandatory steps [skip ci] - ([bc7c4e9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bc7c4e9af375128eb6b5d0924539a44c0402540c)) - @Your Name

### Merge

- HTML report header overlap fix [skip ci] - ([5a64b6c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5a64b6c0afb9ed5e8d09297249057c360be3638a)) - @Thomas M
- architecture diagram in the README [skip ci] - ([5be042e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5be042e088ecc9b440d187a67db282382493273c)) - @Thomas M
- setup.sh ends with what is left for the user [skip ci] - ([a7b3ea5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a7b3ea50e19237426611cb809ca569082ab78b26)) - @Thomas M
- mcp-clients script for Codex and Continue [skip ci] - ([dd54e86](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dd54e863e083446990d3073807770ac68896088d)) - @Thomas M
- posture removes an extra user id 0 account (opt-in) [skip ci] - ([cc34bbc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc34bbcc567bee808961bf05b48c8f24240e3700)) - @Thomas M
- posture keeps a file's SELinux label when it edits or puts it back [skip ci] - ([0873fa5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0873fa5c754360dc18515b8b541c8284c30c82a4)) - @Thomas M

### Wip

- launchers read through (start-stop-daemon, su, runuser, systemd-run, doas) - ([578c55f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/578c55fc34b063aeaf3aee26506f3bb39f03e5b0)) - @medjedtxm

## [0.6.0] - 2026-07-19

### ⛰️  Features

- **(attack)** resolve all ATT&CK technique tactics from the full catalog - ([9956e04](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9956e04b9a3837e4957f9c3f4e13a0d3b0ad0858)) - @medjedtxm
- **(auth)** multi-profile auth storage with legacy migration - ([4660118](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4660118cb043a7e9eff2b4b7038de3828ebe6687)) - @Your Name
- **(auth)** PKCE OAuth helpers for OpenAI subscription auth - ([d1cc1eb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d1cc1ebf35440a47fa9380ba8cbd2222854f4053)) - @Your Name
- **(auth)** lazy OAuth token refresh with file locking - ([d4c9e81](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d4c9e816bd279db0540bf8f7cd1c4b64e19676db)) - @Your Name
- **(auth)** OpenAI subscription login via PKCE + profile-based provider resolution - ([c8dd9a0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c8dd9a02d57d909d255f0380c169adfef3326224)) - @Your Name
- **(correlate)** hash/scheduled-task/user cross-correlation + os_type (Phase 3) - ([89077e2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/89077e2cc42d289acb5c8daff4ec5e67e103cf61)) - @medjedtxm
- **(detection)** Linux auditd ECS rule pack + fix report/schema/VR reds - ([a4903fc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a4903fcb7b2b3353378363af07b305ab100edc80)) - @medjedtxm
- **(endpoint-forensics)** close post-live-range gaps in tools, skill prompts - ([7ad41ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7ad41eafaac3b33260651400bfd9197b2aefe89b)) - @medjedtxm
- **(export)** STIX ATT&CK techniques + kill-chain, MISP source tags (Phase 6) - ([8fea87c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8fea87c6a34ae02ca6af5302934758af936c3585)) - @medjedtxm
- **(hunt)** retain event.code in sample_events projection (Phase 1 C) - ([621cbca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/621cbcab9e487f22a8fc0ec5f701e002457b794f)) - @medjedtxm
- **(investigation)** mandatory report+exec-summary, full-IoC aggregation, behaviour-based hunts - ([8e7435a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8e7435a06fe72b9be1019d88dcdd7e2231b9cdf7)) - @medjedtxm
- **(ioc)** authoritative ATT&CK + kill-chain mapping layer (Phase 0) - ([2102d2f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2102d2f48a89e027e886204d85a92a8ef873c761)) - @medjedtxm
- **(ioc)** extraction normalisation — flat-key analyse + message mining (Phase 1 A/B) - ([dfc568f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dfc568f69a368b5f84cbb395f8e5c6c8d5c7bc47)) - @medjedtxm
- **(ioc)** decode encoded commands to recover hidden IoCs (DIY core + optional chepy) - ([4a9e81c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4a9e81c5ecef36cb1cd8adb2c04be6cbb5dc8309)) - @medjedtxm
- **(mcp)** version-aware ES|QL feature gating + resilient execution - ([391ff53](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/391ff5351f35ab6f3dd369eaaf0d9681ac5f0ab0)) - @medjedtxm
- **(mcp-http)** audit-log every HTTP exchange at the transport layer - ([05bf6f6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/05bf6f67f098c240652be7adf8c4aa5828ff7434)) - @medjedtxm
- **(osquery)** optional osquery side tool with allowlist SQL validator (Phase 5) - ([4aefd9e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4aefd9e5a37d375ed9f5e84729e7361522e03e8f)) - @medjedtxm
- **(pivot)** bidirectional Elastic<->endpoint loop (Phase 4) - ([0304841](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/030484163943f1c7e7b758fcdf0b61b704c66b2a)) - @medjedtxm
- **(schemas)** data-driven, scalable schema layer with a variety library - ([49eb5ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/49eb5acf537120ca687183b9f76f744fea1976d4)) - @medjedtxm
- **(setup)** --full flag installs all optional extras (production-ready server) - ([d65ba9c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d65ba9cfcddfbe23a9dc14f24be02fd5e0300e92)) - @medjedtxm
- **(velociraptor)** add list_clients fleet-discovery tool - ([1aded95](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1aded95490af87e223d8279095337e9d0cb63009)) - @medjedtxm
- **(velociraptor)** name_filter on bulk artefacts to reach a specific row - ([d67daea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d67daeaa8feb80cf05265d437c9c91c9b193e22e)) - @medjedtxm
- **(vr)** endpoint artefact coverage, VR timeline, collection timeout (Phase 2) - ([06a092b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/06a092b6182e9d363785375b5ab77de2ae6eb6b1)) - @medjedtxm
- CrowdSentinel MCP Server v0.2.2 - ([66b86bc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/66b86bc3a5db2c7ded913036c4c476d86d2bac89)) - @Your Name
- add pcap and chainsaw CLI subcommands - ([86cfce4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/86cfce469feeead40517e03f8a24da06cb8ac970)) - @Your Name
- add 'crowdsentinel setup' command for self-contained pip installs - ([9981044](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9981044231363dde79d144e38ffc13f2e409c110)) - @Your Name
- document multi-client MCP support - ([80f9214](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/80f921454289f7d9d67d93de3a29704fdd70070f)) - @Your Name
- add production TLS and authentication support - ([2195564](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/219556466167917b91a2f90e4f073b728267fc33)) - @Your Name
- rebrand server name and add installed size documentation - ([6daf73b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6daf73b56320967d74cc58e58a9fc73f1a9ac6f7)) - @Your Name
- configurable connection with TLS auto-detection - ([769a7dc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/769a7dc56395fc1ca3901374e5cb543376ac8b99)) - @Your Name
- major CLI and analysis improvements - ([13b1c97](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/13b1c97b454825e5fce526815b3e67a6176fbb99)) - @Your Name
- add agent mode to analyse command (--mcp) - ([a125217](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a125217b512b2a193cf31ab64030ff443140f9b4)) - @Your Name
- add agent mode (--mcp) and fix all output formatters - ([50ac102](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/50ac1028beb4ee7cdefe23e4f64438eba56d44a6)) - @Your Name
- add browser OAuth sign-in for OpenAI and Anthropic - ([b5af13a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b5af13ad1ec4d770144cb7e54ec02cf30d41d05d)) - @Your Name
- add CodexProvider for ChatGPT subscription OAuth tokens - ([0209e75](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0209e75252e7495bdad6e9ac7c0238d804b3817f)) - @Your Name
- Anthropic OAuth support with beta headers - ([b622c94](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b622c949eb026a4fa29c0ce1ec9a055c9bd2d043)) - @Your Name
- add --limit flag to chainsaw hunt and update README with agent docs - ([7d94c0d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7d94c0d1200b6f6840edbf36739c54a67d705284)) - @Your Name
- resolve relative EVTX paths and download EVTX samples in setup - ([7a1dd22](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7a1dd22bd501325fb725771c0ed569682fe1e4c2)) - @Your Name
- add CHANGELOG auto-generation and 43 CLI integration tests - ([cbff596](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cbff5967105e429e5d75b6490c5bcfb7ff0bb26a)) - @Your Name
- threat intelligence enrichment, STIX 2.1 export, and related IoCs - ([0b2074e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0b2074e0d129dc75ea3b97d0f5247e040b8ad961)) - @Your Name
- MISP integration — offline event export and live push - ([012d6b8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/012d6b85a3e9d11adb3d506b104de16791b17c6b)) - @Your Name
- system test harness with FastMCP Client, live ES, and Shodan - ([bc95759](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bc95759c94ea389ac1a284074225fdb09dde3522)) - @medjedtxm
- harness module with docs, helpers, and pytest markers - ([ca003bc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ca003bca4f657b31764330413dc73757b695e653)) - @medjedtxm
- add CodeQL and Nuclei DAST as non-blocking CI jobs - ([3b26e78](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3b26e7837c57595cef7cf3bf451fcf9a87f10c32)) - @medjed
- add shellcheck, actionlint, yamllint, pip-audit pre-commit hooks - ([98940f3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98940f3801fc6d7b2f316e864a3a6f73a54c4bb4)) - @medjed
- integrate Velociraptor endpoint forensics into CrowdSentinel MCP server - ([fd602ed](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fd602edf9715cf33b6b99c73d8250c14381435a4)) - @medjedtxm
- add DFIR knowledge resources and MCPBridge resource reading - ([4d38040](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4d38040de9b85a2cfbee852b4f8da363bdfb3e99)) - @medjedtxm
- add connector status doctor - ([04a81b0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/04a81b08a3f6aef0df336ad4e1d4595b683f8052)) - @medjedtxm

### 🐛 Bug Fixes

- **(asset-discovery)** keep .ds-* data stream backing indices - ([948cd6f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/948cd6fca1e47e8199cede0026701f43eafb0549)) - @medjedtxm
- **(auth)** address code review findings - ([43eb043](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/43eb0436a4c7ce4885ef2ca9b9c5808f55ef0105)) - @Your Name
- **(auth)** address 3 critical security findings from PR #2 review - ([ec34449](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ec344498c4ed3cd51f0add2dddb5a18d27ed12f2)) - @Your Name
- **(capture)** de-noise signature-less VR bulk artifacts (shimcache flood) - ([8e4d267](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8e4d26737c197dfa1e609c83016868e382b3cdf1)) - @medjedtxm
- **(chainsaw)** resolve relative sigma_rules_path/mapping against data roots - ([40d3d0e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/40d3d0e53095b59455b987145896c422780bd124)) - @medjedtxm
- **(ci)** clone detection-rules before uv sync in test jobs - ([60ec9d7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/60ec9d7d63c489e2266f39708ea8f868ed7fac7b)) - @Your Name
- **(ci)** skip tshark tests that require system wireshark package - ([8ba8af5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8ba8af51c566310a5ec84bf3dcc990a1cab7fa80)) - @Your Name
- **(cli)** analyse no longer requires a live Elasticsearch on piped stdin - ([2c0f57d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2c0f57dbe244d52cb0ed53f3221b2520990076ae)) - @medjedtxm
- **(correlate)** resolve adversarial-review findings on the Linux path (Phase 3) - ([fa20c37](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fa20c37af40b231af67bddeac3323a4e3ec029b8)) - @medjedtxm
- **(deobf)** add imghdr backport so chepy works on Python 3.13 - ([82140e1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/82140e148219f941f1044f3883220e7577f5b575)) - @medjedtxm
- **(deobfuscate)** correct chepy integration — chepy has no magic(), use base decoders - ([a486ff1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a486ff18bd2a00f53317328e49116f7c532c8d33)) - @medjedtxm
- **(deobfuscate)** close 5 Codex-review findings on encoded-IoC recovery - ([13de1ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/13de1aced085fd63a5b98450d29ed78eeeaa997e)) - @medjedtxm
- **(deobfuscate)** drop chepy — implement base32/45/36 in stdlib (kills pgpy landmine) - ([df9a575](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/df9a575afce7a866e904ba6976c0886dfaddc9c5)) - @medjedtxm
- **(doctor)** load dotenv and use non-mutating storage probe - ([28d9506](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/28d950634c17fb99c687bc94752c8bd2265c55f4)) - @medjedtxm
- **(esql)** repair string-corrupting comment stripper + gate ':' and STATS..WHERE - ([ab9c524](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ab9c524b6f15c89e7ab9752f9f9a9a4e71d5161b)) - @medjedtxm
- **(esql/eql)** translate winlogbeat value semantics to stop silent false-negatives - ([7c7c216](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7c7c2162b71b61a62b499405e8c72aaa7cba6e16)) - @medjedtxm
- **(esql/eql)** population-aware field substitution (real OBS14 fix, live-verified) - ([a5eb294](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a5eb2942e415a6d50327e9ff324d449e7246deab)) - @medjedtxm
- **(export)** harden STIX ATT&CK embedding per review (Phase 6) - ([a42d5df](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a42d5df2a5107267f1377a7a4b2d225f16630bcd)) - @medjedtxm
- **(extract)** pull C2 IPs/URLs embedded in command/message/script text - ([8aec3d4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8aec3d425a4b29be104b28438872def202b7bf37)) - @medjedtxm
- **(extract)** don't location-denoise live pslist/netstat VR rows - ([01325b2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/01325b28e1d86052deb5502b0c873d54f19b8e63)) - @medjedtxm
- **(extract)** live pslist/netstat rows skip signature de-noise too (live-verified) - ([43b8ea0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/43b8ea03b08f200cd3b965bb76f96fc693002458)) - @medjedtxm
- **(hunt)** count-only kill-chain stage helper + escape Lucene wmi query - ([69896bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/69896bb10dd4ea9678851c8a31d57272a35c3d6f)) - @medjedtxm
- **(hunt)** hunt_for_ioc(ip) no longer 400s on ip-typed fields - ([c0cef5a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c0cef5afe4be380b999facda5dca47242af4118d)) - @medjedtxm
- **(hunt)** analyze_process_creation sees Linux process creation + summarizes - ([ec57344](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ec57344bbb4f311ab7f4e92fb756703a6b1bac4b)) - @medjedtxm
- **(hunt)** get_host_activity_timeline summarizes instead of dumping raw docs - ([8674eb6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8674eb6c6f956c7541d6a3769ae5af9ff69d2901)) - @medjedtxm
- **(hunt)** hunt_by_timeframe process/command patterns match Linux, not just Windows - ([25fb772](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/25fb772b945bccee0a41d3e47dd851e0615a3b15)) - @medjedtxm
- **(hunt)** hunt_by_timeframe summarizes instead of hard-truncating (OBS27) - ([83acb3f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/83acb3f06789fb8c353522c579421b07cf126bfd)) - @medjedtxm
- **(hunt)** population-aware schema for hunt_suspicious_process_activity (OBS26) - ([fec560a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fec560ab95ff5ed60900acb0ee3cd659e6680b34)) - @medjedtxm
- **(hunting)** ECS keyword fields have no .keyword subfield — root cause of quick_triage false-CLEAR - ([130d80b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/130d80becaed0e1f11abc768848d41d813609ded)) - @medjedtxm
- **(ioc)** tolerate condensed hunt schema in report + widen hunt coverage - ([ee2dc81](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ee2dc810ea5d5e541676f6e9daec671f967a0b51)) - @medjedtxm
- **(ioc)** address review — clamp agg_bucket_size, timezone-aware datetimes - ([2d2d6a3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2d2d6a342e0c28500f45edb59628d26777373509)) - @medjedtxm
- **(ioc)** decode the `message` field too — hunt-output path left iocs_found empty - ([369af45](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/369af457d60d8a402f2fca0fe657b018264bef5d)) - @medjedtxm
- **(kill-chain)** map_events_to_kill_chain handles flat/leaf events + message content - ([37ad67c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/37ad67ccc293c36e619887b24073260beb30d36a)) - @medjedtxm
- **(linux)** Linux kill-chain hunt queries + auditd schema + nested-hit parsing - ([f72daa0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f72daa0217adbaae87aba4ac5b5fe0d38c32a4dc)) - @medjedtxm
- **(mcp)** IR-surfaced gaps — autoruns IoCs, suggest_rules platform, behaviour-based + cross-schema hunting - ([ab3f338](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ab3f338c923fb1164f908675482857f698837db2)) - @medjedtxm
- **(mcp)** surface data streams in ES|QL discovery + label osquery execution host - ([51ea5a7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/51ea5a70890d84b27f0deb7b10b7e7ff97fbfe34)) - @medjedtxm
- **(mcp)** PR-A quick wins — rule noise + suggest cap + data-stream metadata - ([ee793b8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ee793b8b2311c5b93173a0f52cb9e233c5efe426)) - @medjedtxm
- **(mcp)** PR-B — stop polluting the IoC store (extractor, osquery gate, report de-noise) - ([acd4a0d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/acd4a0d3942f07d5cfd275c3065a74eec2810943)) - @medjedtxm
- **(mcp)** hunt store-capture + Linux ATT&CK mapping + pslist de-noise - ([c88922d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c88922d231feff8030c0927d8a69993b14791c02)) - @medjedtxm
- **(mcp)** CIDR-sanitize ip-field wildcards + coverage-preserving execute_multiple_rules - ([f978fae](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f978fae3a9e2675f781b64782d8f19e0c644a383)) - @medjedtxm
- **(mcp)** repair 4 Codex-found endpoint/capture defects - ([a28d2d0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a28d2d06f3178b5a46413288d69915f6864967d2)) - @medjedtxm
- **(mcp-http)** validate Origin header and report our own version - ([7b2861b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7b2861b1f4319a97cf53725b233a53a40d0abc7a)) - @medjedtxm
- **(misp)** export_to_misp emits real MISP JSON, not MISPAttribute reprs - ([2990417](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29904172b41e1d808e460d4d47a711ae1bbef034)) - @medjedtxm
- **(misp)** export_to_misp drops benign IoCs + source scoping (OBS19b) - ([7cc0540](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7cc05404571ab055f9b1804feaacee42323f5377)) - @medjedtxm
- **(obs)** trace surfaces truncation + ES|QL trims rows instead of string-truncating - ([f16f44d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f16f44d03fe21c13eaae283958a8607a37fe1207)) - @medjedtxm
- **(obs+rules)** lean ES|QL sample_results trims not string-truncates; remind on missing rule dirs - ([dea4714](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dea4714a6e64d11d626a6c5dcae2e3e8e07a43a3)) - @medjedtxm
- **(osquery)** close comma-join allowlist bypass in the SQL validator (Phase 5) - ([75032d7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/75032d7b5c204c3d76f791ec879de438f34891c8)) - @medjedtxm
- **(osquery)** [**breaking**] replace regex SQL validator with sqlglot parser — closes CRITICAL bypasses - ([862f2a0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/862f2a021a606898149acbc7e0adfa4386902d53)) - @medjedtxm
- **(osquery)** don't advertise unimplemented Fleet mode + wire manifest.host gate - ([1a1264b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1a1264bc4b70b34a4b1297f8d89418d8a922a062)) - @medjedtxm
- **(pivot)** resolve adversarial-review findings — CRITICAL source-merge bug (Phase 4) - ([be13c4d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/be13c4da2cfbb6e2aa1f3ac51dd5e5bb47b684b9)) - @medjedtxm
- **(report)** cap benign VR flood in the investigation-report timeline (OBS21) - ([357a434](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/357a434349ee6eb2822596cb265daf46f74ef4fb)) - @medjedtxm
- **(report)** guard severity access on non-model timeline events (OBS21 follow-up) - ([25d20d8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/25d20d836cc16d231449e05fa34b2f7548fb4a7f)) - @medjedtxm
- **(report)** keep investigation report JSON valid under size cap + de-noise VR timeline - ([17c1602](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/17c1602f66fabf9a62796f3fae126cd5d885764d)) - @medjedtxm
- **(response)** stop blanking non-ES tool rows in the size summarizer - ([88d15b4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/88d15b49874e29c217af17a4172ed91e97212acc)) - @medjedtxm
- **(review)** harden audit middleware and isolate live-tier environments - ([5ab112f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5ab112f9b4df5376f5341b93b705f2adfed40773)) - @medjedtxm
- **(rules)** execute_multiple_rules reads Lucene "response"-nested hits - ([66b134f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/66b134fa4a3c49ae727cf566d47d0bb5b9a2c1fd)) - @medjedtxm
- **(rules)** repair 642 broken EQL detection rules - ([582ae39](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/582ae39e2966038cbc7850a858ab04f779c52074)) - @medjedtxm
- **(rules)** gate COMPLETION/INLINE ES|QL + retry ES transport + repair macOS rule - ([39a69ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/39a69acbc9610e48c0cb2dd28ad2051acb9ed04b)) - @medjedtxm
- **(rules)** repair 6 EQL regex rules broken by PCRE->Lucene RegExp mismatch - ([313b996](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/313b9961485389c6a35f267b24f05b124e87eea9)) - @medjedtxm
- **(rules)** validate_rule_for_data checks the rule's queried fields are populated - ([4055a47](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4055a47b6b4bc4fa02d8d5faaa7075b452b4df36)) - @medjedtxm
- **(rules)** skip rules with a leaked Sigma-converter repr at load time (OBS12) - ([49b58b4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/49b58b4342ea06ab244c55f5523c8af0a091c8e2)) - @medjedtxm
- **(rules)** collapse the 37 repr-leak skips into one summary log line - ([2643c02](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2643c02599d7fbe82a25a2e004e864ebd426b2eb)) - @medjedtxm
- **(schema)** ECS matches events by event.type, not event.action (OBS26 part 2) - ([f4d1b49](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f4d1b4921e80eadf65a854d848ad97b1e4a5c10e)) - @medjedtxm
- **(schema)** detect ECS-normalised winlogbeat instead of crying message-only - ([673e0f9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/673e0f9c52cac98fb095bcaa5f6822b984a4df99)) - @medjedtxm
- **(security)** sanitise percent-decoded request paths in audit logs - ([9a2f707](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a2f7071ea662ef9816a02d9128ab97f2fb3f928)) - @medjedtxm
- **(setup)** deterministic on a fresh machine — optional tools/dirs never abort - ([8b5bffa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8b5bffa26e64e43d255532d3faa7cc1b38c7123d)) - @medjedtxm
- **(setup)** fetch detection rules before deps so fresh-clone `uv sync` succeeds - ([ef896de](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ef896de210465bde1d556d78f42f11060842400e)) - @medjedtxm
- **(state)** get_shared_iocs(active_only) scopes to THE active investigation - ([bba54f8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bba54f8b85619c83bd067aa0bd3316aa2c2706da)) - @medjedtxm
- **(storage)** use timezone-aware UTC datetimes, drop deprecated utcnow() - ([b78af64](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b78af648b9bb84dba8da70a6ac052972768c0644)) - @medjedtxm
- **(timeline)** describe ECS/auditbeat events instead of "unknown on unknown" - ([e2484ec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e2484ec2b46042d938ff0965769df84e10d886fe)) - @medjedtxm
- **(timeline)** de-noise benign VR flood in build_unified_timeline (OBS17) - ([1d680c1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d680c10e6fb14f67334551e425ed056c7716b58)) - @medjedtxm
- **(timeline)** threat_hunt_search feeds FULL docs to timeline extraction (A4 gap) - ([ff81da4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ff81da499a26a9ce1dec911779c24454b1adad48)) - @medjedtxm
- **(triage)** compact quick_triage top_events so the report fits the response cap - ([8f68d30](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8f68d3053a8e0a65d3665320db68ff52d071881f)) - @medjedtxm
- **(velociraptor)** amcache projects real artifact columns, not nulls - ([ffc3336](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ffc3336ceeecc22271ccc4bf6337ff8be89e762c)) - @medjedtxm
- **(velociraptor)** evtx IdRegex was ignored — send the artifact's real IDRegex param - ([006df37](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/006df374fdc3349cb450524e64183062e1c9c822)) - @medjedtxm
- **(velociraptor)** accept real-world globs in artifact parameters - ([d6254b9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d6254b9d2c21731826b150f4131a4417e87ee825)) - @medjedtxm
- **(velociraptor)** stop silently truncating Linux netstat/pslist - ([fc43f57](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fc43f57196f0a7478f2554d4faf0d91592352aea)) - @medjedtxm
- **(velociraptor)** split params on key= boundary so apostrophes don't swallow following params - ([134f01f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/134f01f948d2f89de16844498122ac7c703b4ab6)) - @medjedtxm
- **(wireshark)** repair decode_traffic — build a tshark command list - ([31b3f33](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/31b3f33fe7e54730158063a9b557e9c8e914b134)) - @medjedtxm
- use public repo URL for logo so it renders on PyPI - ([41e5139](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/41e5139db4890aaf0f0440c85d7ef0e96e891b1f)) - @Your Name
- use relative path for logo to render in private repo - ([05164c0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/05164c0425da23b0f6a971d632daec488be759f1)) - @Your Name
- logo and badges for PyPI rendering - ([67bb2d5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/67bb2d5f922416c1936f8e9d1600dc6b8a81c2ca)) - @Your Name
- transparent logo and bump to v0.2.4 - ([ef60bab](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ef60babc5b0bf479ecae81466980ac82c2c89f37)) - @Your Name
- logo with interior black preserved, only outer padding removed - ([1f5cbaa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1f5cbaa956c0e31de8639f707d47270e7d3b11de)) - @Your Name
- add -p, --tactic, -s, -l short flags to rules subcommand - ([909dd5c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/909dd5c860b603283854b47218be02be50ef9a89)) - @Your Name
- use raw URL for demo video auto-play - ([0381f9e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0381f9e25b1a4ac84d1b22a4bd4507bf35d805db)) - @Your Name
- use markdown image syntax for video embed - ([3cfc83e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3cfc83e87d748ed79b8f12f4f90baa191b5ad026)) - @Your Name
- bust cache on Python version badge - ([7df51b8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7df51b801c6ac43a0bb848fd49ed74f36f62f097)) - @Your Name
- resolve path issues for PyPI-installed package - ([235447f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/235447f0c039b3e9b0b560e14ce2b62b9440ba82)) - @Your Name
- address SAST security findings (CWE-22 path traversal, hardcoded tmp, URL scheme validation) - ([9f2356b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9f2356b9d72cffec13f0eeaa73c377c724d43786)) - @Your Name
- beaconing detection thresholds and byte_count parsing - ([65852de](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/65852ded69697ae953da3ca5c423d8cd64c58937)) - @Your Name
- summary and table formatters for analyse output - ([1e3dba8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1e3dba8a00234cf97f6606f8b089b12992899bfa)) - @Your Name
- add table/summary formatters for PCAP, detect, and beaconing output - ([c5a7177](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c5a71772dfb26a6b9c79718a59b06f1ba0ac4d5e)) - @Your Name
- rewrite OpenAI auth to use Device Code flow - ([75d34e0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/75d34e0fb7ed17f483a83156af1e7d3254002aaa)) - @Your Name
- independent auth with both browser and API key options - ([d1a9a0e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d1a9a0e1182b927e5938dcd624bf23c875b7ae5a)) - @Your Name
- CodexProvider streaming with correct model and API format - ([1fa7c61](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1fa7c617bcf434c7cbc0bcbf970f883bc5f9a9c5)) - @Your Name
- hunt_adjacent_stages calls client method directly instead of MCP wrapper - ([c0d4f46](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c0d4f46161c576f954fef87c9d4f0eaa2a60172d)) - @Your Name
- eliminate all MCP tool-to-tool wrapper calls with direct client methods - ([519e8bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/519e8bb397e10b07d66f3aea376c105fc3345e8c)) - @Your Name
- add missing import in _hunt_stage helper - ([6c4cc5f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6c4cc5f17f536db50df38baf2c3db821bf0d9bfd)) - @Your Name
- add schema descriptions for iocs, search_results, events parameters - ([16c6890](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/16c689078ba572ec95de9d79743c1dae50491640)) - @Your Name
- generate_iocs confidence type mismatch and threat_hunt_search None rejection - ([f6a3f35](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f6a3f35b29faded56cf4d3b4ef7aa678a67088cb)) - @Your Name
- sort imports in CLI test files - ([61e14e3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/61e14e3069e50972fd308a4f1fa8c740e4ab099f)) - @Your Name
- CLI subprocess tests use sys.argv injection for CI compatibility - ([4174e7a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4174e7a6f9f8a703918423aded5e64b60e3e0f7d)) - @Your Name
- skip analyse CLI tests when no Elasticsearch available - ([ebd7de3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ebd7de37fa78ec625b1a7f950a03f130f2975bf9)) - @Your Name
- extract results from last tool output when max_steps reached - ([a37902c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a37902cbfe6ae0449bdfa927142afec4d41ee56c)) - @Your Name
- make frequently-failed tool params optional with guards - ([305f5ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/305f5ea13c111dff69139cdb2363ea4e737d2350)) - @Your Name
- always refresh Codex token and auto-login on first use - ([e839c28](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e839c28cc28b4bb0fae3c956cbc2fbd86f9267fa)) - @Your Name
- embed demo video as playable mp4 in README - ([55e1052](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/55e10523ec79df139fc210ecc73bce891a0332e5)) - @Your Name
- restore clickable thumbnail for demo video - ([6d289f2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6d289f26a3bc42c9f13becc52d2602d8967f0f58)) - @Your Name
- address code review findings on threat intel PR - ([15759e3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/15759e3946ce5ca519ccf538e0d8168bbc087098)) - @Your Name
- improve Nuclei template accuracy from code review feedback - ([b23d22f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b23d22fc347e1f193f1da46bc7fcea90baf426ea)) - @medjed
- persist active investigation to disk for cross-client IoC sharing - ([081728c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/081728ccc73fd25f6084c6823fc603ba028b77f2)) - @medjedtxm
- unify investigation state singleton and wire SIEM auto-capture - ([2cec220](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2cec22081401fcbc79e5eee0b45581176b5116c1)) - @medjedtxm
- address code review findings — VQL injection, API contract, timeline, private API - ([7fdfe17](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7fdfe1742924e0c7b7a25485604a253e90671a3d)) - @medjedtxm
- Windows netstat artifact split, missing filter, hostname regex escaping - ([6b34267](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6b34267c6f7167d1fffbb3dcc78b1aa95703d314)) - @medjed
- close 4 false-negatives from the Codex review of PR #12 - ([0519c7d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0519c7d20a8cce0747d4912c29e69823edc8a7d0)) - @medjedtxm
- close 4 P2 false-negatives from the Codex re-review of PR #12 - ([069c2b4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/069c2b4e20a855316dc039339fbaba1ca99204ff)) - @medjedtxm

### 📚 Documentation

- **(investigation)** collect retrospective execution evidence, not just live state - ([18b624d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/18b624de1ee973de7fe6d8e434047394fd5a135b)) - @medjedtxm
- **(readme)** add cyber range section with v1 topology + v2 enterprise AD roadmap - ([28f7397](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/28f7397f8e595e9beec61b867709e9e88f351eb6)) - @medjedtxm
- **(readme)** add Falco, DefectDojo, Grafana to v2 range architecture - ([8ea0cae](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8ea0cae3896e903b89d35ff0be103e48b9b5d1b8)) - @medjedtxm
- **(readme)** replace Carbon Black with Wazuh on the EDR roadmap - ([2a38889](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2a3888955f3f0c4f3f27a7ac13fde03cbbf1e842)) - @medjedtxm
- highlight investigation state in project description - ([b37392b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b37392b48bd0b06bff3dbd9671852f554394a98f)) - @Your Name
- update README for self-contained pip workflow and roadmap - ([707bab6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/707bab6492b1b7c33630705097e65a91a8f818d5)) - @Your Name
- add demo video (13MB, 720p, no audio) - ([ac4192c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ac4192cb587ea9bc007e274698c6039baf02f989)) - @Your Name
- add demo video section to README - ([2daedee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2daedeea8a0408c7c57beb9ae978331047e447d0)) - @Your Name
- fix demo video embed with HTML video tag - ([98adb3e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98adb3ef12546e79c1bd30a8880851248a16e229)) - @Your Name
- add demo video - ([89cf2dd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/89cf2dd2b602d83582152244283026742d31ee2d)) - @Your Name
- embed demo video in README - ([9772ee5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9772ee51aa17f3ed543b5a148ba9f266b36b9794)) - @Your Name
- add MCP Official Registry link to README header - ([8a1fc51](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8a1fc513b08110e8a29aa95c36d77113281778a5)) - @Your Name
- add PyPI install badge, MCP/PyPI links, and clickable demo thumbnail - ([f21b233](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f21b23350d3ae4c9a13e46263d48b4f405278075)) - @Your Name
- rebrand to CrowdSentinel, update to British English, fix outdated references - ([fafa4b3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fafa4b3fc42d91c3ce6c0cf59762589c49088a04)) - @Your Name
- add pipeline examples for failed auth and process execution analysis - ([07bb599](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/07bb599bd944d1ad793464da20acaf41c1608cff)) - @Your Name
- add agent mode, auth, and pipeline examples to README - ([2525615](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/252561554e6d05e080df46af81aec016d3840b13)) - @Your Name
- add development/security testing disclaimer to README - ([3656978](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/36569781b45783ed16e9f4353a72c62072b1ee18)) - @Your Name
- update CHANGELOG.md for v0.5.3 - ([efc3700](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/efc37003c724732f252c605ea676bb966968671c)) - @github-actions[bot]
- update CHANGELOG.md for v0.5.4 - ([4fe3393](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4fe3393a1f0f90f86451df9427a2f025c922749d)) - @github-actions[bot]
- update CHANGELOG.md for v0.5.5 - ([a753d3d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a753d3d3180748a378f8f6db0c7dbdad7734ceec)) - @github-actions[bot]
- update CHANGELOG.md for v0.5.6 - ([56f73ee](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/56f73ee18bc9915b58eeefa7c54bb863f2ce09a9)) - @github-actions[bot]
- manual testing guide for auth system - ([e6a5d0c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e6a5d0ceca286c7ac15e579ef22f9b41f51b108c)) - @Your Name
- add Velociraptor improvement plans and update README - ([a5cb02a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a5cb02acb1d8124b6f285c60f54cf4b01960776c)) - @medjedtxm
- add crowdsentinel-range companion project plan - ([1f05317](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1f05317cc38cb6b2b7e6474d8969fd4cb4df323e)) - @medjedtxm
- generalise investigation skill hunt guidance + 2 anti-patterns - ([5764aad](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5764aadebdca7501757c90ebc6c5c2d6d9769a85)) - @medjedtxm
- design CLI MCP parity expansion - ([19219c3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/19219c3ba3308c4e916ff34358826d4d4ec62bbd)) - @medjedtxm
- plan — deobfuscate encoded commands to recover hidden IoCs (DIY + optional chepy) - ([1dffcd8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1dffcd881a5f2462f6d479ebb1b034c96d1caff7)) - @medjedtxm
- refresh README/ARCHITECTURE to the current 139-tool surface - ([8d53b3e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8d53b3e4bbd081ec1632256b90429bdd1abf2323)) - @medjedtxm
- update CHANGELOG.md for v0.6.0 - ([e9d5c59](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e9d5c59ac2bab43d40d4525e72ada404ccfbdfcb)) - @github-actions[bot]

### ⚡ Performance

- **(correlate)** collect pslist/netstat/amcache once, not per IoC - ([b3b2933](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b3b29335f22fb8d5308d436966e56a83ee7275da)) - @medjedtxm

### 🎨 Styling

- **(deobfuscate)** ASCII recipe separator (base64->utf-16le) for log/JSON portability - ([4517adb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4517adbb1783f880509ed8bec3867b98925b4ae7)) - @medjedtxm
- add CrowdSentinel module docstrings and project comments - ([7bff001](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7bff001191de4b52b914cbca61a500593eb67952)) - @Your Name
- apply ruff format and trailing-whitespace fixes across codebase - ([625efb6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/625efb6127114af9347575cdb609f7d64e300838)) - @Your Name

### 🧪 Testing

- **(auth)** comprehensive integration and edge case tests - ([1b59544](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1b595449cd3e172955178e51fd878d12813fb329)) - @Your Name
- **(ioc)** authoritative MITRE ATT&CK validation + final-acceptance harness - ([b550027](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b5500273b9fa3c56bbffb2c54fb8586ed3941695)) - @medjedtxm
- add MCP tool-layer tests for ThreatIntelTools - ([b43ec63](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b43ec63fbb68c7536afa7779cb184d5e90d375d8)) - @Your Name
- add Velociraptor integration tests - ([f5b3c2e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f5b3c2e2b86606f3d9fb8abde0cff79f455bd57d)) - @medjedtxm
- bottom-up tiered test suite with live integration/API/E2E tiers - ([cc55a96](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc55a96c55d98834dec7fb72291c2c00f3966659)) - @medjedtxm

### ⚙️ Miscellaneous Tasks

- **(lock)** reconcile uv.lock with the deobf/chepy extra - ([48edf09](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/48edf097c077b0bc78e39df717ae61438724aebb)) - @medjedtxm
- **(patches)** vendor durable patch for 4 ES|QL hunting query fixes - ([5038f9f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5038f9faa2c4ebf9a1517a33e2c11f0ce9753aed)) - @medjedtxm
- **(publish-mcp)** bump mcp-publisher v1.5.0 -> v1.8.0 - ([f423720](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f423720b7d1f7989328bb6d3a173f3d23e22487b)) - @medjedtxm
- **(release)** bump to 0.6.0 and refresh MCP registry description - ([a4f5a41](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a4f5a41de5e689f8583b4f493977dc56e462ee5b)) - @medjedtxm
- **(setup)** install crowdsentinel-investigation skill + clear pre-existing shellcheck debt - ([ba60706](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ba6070606303297695fd6b0d2f4b9993e437c12f)) - @medjedtxm
- simplify PyPI workflow to single package - ([eb84f35](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/eb84f35c0ee238151709e24905aec0cf5e985711)) - @Your Name
- upgrade mcp-publisher from v1.0.0 to v1.5.0 - ([29e6d80](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29e6d8018f65291a5c7eb32472e3c7269852f16a)) - @Your Name
- add workflow_dispatch trigger to MCP publish - ([2119e99](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2119e99228b4181bbce95641780aee10ad9787aa)) - @Your Name
- fix mcp-publisher download URL for v1.5.0 naming convention - ([2983794](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29837943fc47afe1dd45fc385aded359d255c36d)) - @Your Name
- clone detection-rules in PyPI publish workflow for TOML rule bundling - ([19d57d9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/19d57d9912b3153211cc530ec7ea5a10ad4936c1)) - @Your Name
- build wheel directly from source tree, skip editable install - ([1acf825](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1acf825774015385439b900359b597eda880493f)) - @Your Name
- update server.json version to 0.3.3 - ([6a2a57d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6a2a57dd9ee0e028ccf0df5065dee6bcc6e61c78)) - @Your Name
- add SAST pipeline, Renovate config, and secrets baseline - ([de5c800](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/de5c800b3178e02635ed446ccd7bb40bbef785e3)) - @Your Name
- ignore CLAUDE.md in git - ([84d5697](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/84d5697a5d5822d497bf2d2bc310f3ad35860542)) - @Your Name
- update secrets baseline for agent module example strings - ([93d2a3b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/93d2a3bca585fc7dc95db5ec3c111a7cb3fe339d)) - @Your Name
- add linting and type checking to CI pipeline - ([16bcf1d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/16bcf1da75c8f07ca7976f34dcb77f78079fdfc4)) - @Your Name
- add ruff linting, fix undefined ChainsawClient, auto-format codebase - ([eb78777](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/eb787771fbda00ebdd61f135386a49bf2229cb46)) - @Your Name
- gitignore docs/plans and remove from tracking - ([5d45caf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5d45caf87b182b1fe13653caba8d91c16c04882b)) - @Your Name
- add pre-commit hooks with ruff, bandit, and detect-secrets - ([48ad851](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/48ad851ee1df0c4816c73aa7e88fe78ad409d68c)) - @Your Name
- ignore local artifacts + sync range plan (codex review) - ([e3f458a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e3f458a4b1b32c92f69a61c50043b8fb7d78667b)) - @medjedtxm
- skip CodeQL on the private mirror - ([370d274](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/370d2746afaddf8ac43acac8bea6b1b4cbcedc76)) - @medjedtxm

### Merge

- MCP stress-test fixes into report-truncation branch - ([2717d2c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2717d2c4f344862fe3d504a99a6b06ba638cf861)) - @medjedtxm
- bring report-truncation branch (2717d2c) into the fix worktree branch - ([033b3e9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/033b3e963388a9ac6102bd60b1e49c5ce135c652)) - @medjedtxm

### Release

- update version to 0.3.3 - ([824fc2e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/824fc2ec0d94ebe638a46178b54ff37c8a557e63)) - @Your Name
- update version to 0.3.4 - ([521d3f5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/521d3f5afe1e21b3e246455bad48885d4a147d94)) - @Your Name
- update version to 0.3.5 - ([6269f62](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6269f62022536d2aa5ff218e0df390cc97d2f97f)) - @Your Name
- update version to 0.3.6 - ([98147c6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/98147c65d5a68caf57c37b19fbaf65b7ad97540c)) - @Your Name
- update version to 0.3.7 - ([e9c517c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e9c517ca0a2270e25a3618aea92710ad68ffad61)) - @Your Name
- update version to 0.3.8 - ([36c2bc1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/36c2bc14d359430a1ef6a17424ade7ad143f7ddb)) - @Your Name
- update version to 0.3.9 - ([4db8d0c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4db8d0ca2f9c0f8eb865ee1fb0bf5872bf8e45e5)) - @Your Name
- update version to 0.3.10 - ([0e5f618](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0e5f6182f0fe944a097bcf206edfb0f01ff441cd)) - @Your Name
- update version to 0.4.0 - ([af8fe9f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/af8fe9f7472d4c3c36cfbbb4193c72f825699655)) - @Your Name
- update version to 0.4.1 - ([a9cbfe2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a9cbfe2ee48e9e28db07961298ef1ba8ba360e8b)) - @Your Name
- update version to 0.4.2 - ([4f475d0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f475d05cde9d2a0f509d0d8237afd7d41fc03d7)) - @Your Name
- update version to 0.4.3 - ([1308807](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1308807dc025859c4970ede79461bfdd89303c1c)) - @Your Name
- update version to 0.4.4 - ([9c5bc9a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9c5bc9a72155d678b423778e3c8f7a33a5aa96b4)) - @Your Name
- update version to 0.4.5 - ([b855ca6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b855ca6b50ce209b37beb457ba570da5147c2960)) - @Your Name
- update version to 0.4.6 - ([f458f17](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f458f17bc9ba08e21a968110a3d53b4431ecf1e8)) - @Your Name
- update version to 0.4.7 - ([25cc8b2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/25cc8b24e8e17f26913bed9ec6c7b3adacf2b414)) - @Your Name
- update version to 0.4.8 - ([1ca9706](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1ca970698f529f60499b6a5d9c18cb7f1c8ed013)) - @Your Name
- update version to 0.4.9 - ([05f7d57](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/05f7d572a65c6ff95ebc9d023594f1a17d88869d)) - @Your Name
- update version to 0.5.0 - ([0665b40](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0665b40fc9e6a8b1805d9160fda09b509059ab82)) - @Your Name
- update version to 0.5.1 - ([9a2d81e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a2d81ed5cd6e6f526cd0aca96e267772c66ee0b)) - @Your Name
- update version to 0.5.2 - ([3911b84](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3911b8430f596865607b8cb27bf838caef0dc201)) - @Your Name
- update version to 0.5.3 - ([ccd511c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ccd511ce72347289c0d25982812dab16c7f9ff47)) - @Your Name
- update version to 0.5.4 - ([8e45a54](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8e45a542b9a4a4c5cf275b0b77bc4e9cf0820660)) - @Your Name
- update version to 0.5.5 - ([23f3ab1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/23f3ab1b8c2ac35e1c5891b9101aec35c8801fa8)) - @Your Name
- update version to 0.5.6 - ([7abad0e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7abad0e7be670c1845e4f961f47cfeb1d3f81383)) - @Your Name

<!-- generated by git-cliff -->
