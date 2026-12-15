# Changelog

## [0.7.5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.7.4..v0.7.5) - 2026-12-15

### 📚 Documentation

- update CHANGELOG.md for v0.7.4 - ([8c27863](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8c27863b8ba77795b3abaf558ea7b885dddaedef)) - @github-actions[bot]

### ⚙️ Miscellaneous Tasks

- sync with v0.7.5 - ([1c5e938](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1c5e93819d3c2e71713bd8e434db45b5bd66ab44)) - @Your Name

## [0.7.4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.7.3..v0.7.4) - 2026-12-12

### 📚 Documentation

- update CHANGELOG.md for v0.7.3 - ([0e67d55](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0e67d5594caea8b96084b98f454d579c30b56228)) - @github-actions[bot]

### ⚙️ Miscellaneous Tasks

- release jobs go green and the MCP registry gets the released version - ([727eced](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/727eced9cfe7d7bd002de13ec776c11a03f24df9)) - @Your Name
- sync with v0.7.4 - ([c474ffc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c474ffc419fa635ce474f4febbb78b9304436280)) - @Your Name

## [0.7.3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.7.0..v0.7.3) - 2026-12-06

### 📚 Documentation

- update CHANGELOG.md for v0.6.0 - ([bfca612](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bfca612f46728f69ce93b2d0ef82a08bbc69e1d1)) - @github-actions[bot]

### ⚙️ Miscellaneous Tasks

- sync with v0.7.3 - ([102f2bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/102f2bb5b70a6e388875d5671d25e413a1b1f59b)) - @Your Name

## [0.7.0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/compare/v0.6.0..v0.7.0) - 2026-11-30

### ⛰️  Features

- **(posture)** Linux demo gaps - safe library quarantine, sshd host-based, no-password services, network notice (#64) [skip ci] - ([c2c064c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c2c064c67d42569e4abf4a9d11fcb135b67cf75f)) - @Thomas M
- posture toolset phase 1 foundation (scope guard, inventory, ledger, read-only MCP server) - ([f767bb9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f767bb9f43027c8248a7a778bedc8999664ac487)) - @medjedtxm
- posture ansible-runner executor with check-access (phase 1, slice 2) - ([717d6bd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/717d6bd473dda9123b636835babe57833e4d4407)) - @medjedtxm
- posture tool store with a generated, upstream-verified lockfile (phase 1, slice 3) - ([03ca5b1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/03ca5b103145b3f8fa92249e6568c2c5da90efce)) - @medjedtxm
- posture IR host holds and findings store (phase 1, slice 4) - ([9f7def3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9f7def3ca024ab012de053187f6766beb65a1c03)) - @medjedtxm
- posture setup engine and `crowdsentinel posture setup` (phase 1, slice 5) - ([f1054af](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f1054af0de1ae28449d59c19b94465d0f96d630c)) - @medjedtxm
- setup.sh --with/--only posture, pinned collections, venv check, uninstall (phase 1, slice 6a) - ([1641e57](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1641e57b99c982ff02f4c5ec04c5c6718d42c8e9)) - @medjedtxm
- posture system mode: service account, root-owned venv, sudo-gated operators (phase 1, slice 6b) - ([0400e28](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0400e2859b8b4bbd89c8b01f4ebab348a4efa1ea)) - @medjedtxm
- posture rollback, crash-safe setup and ledger, Elasticsearch findings store (phase 1, slices 7-8) - ([345e997](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/345e997b289e47eea182063a122d4bc376466957)) - @medjedtxm
- posture HTTP transport with JWT auth and systemd service units (phase 1, slice 9) - ([443b138](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/443b1387753382fba68bb8c463bf97a90febc528)) - @medjedtxm
- posture execution environment: playbooks in a pinned container image (phase 1, slice 10) - ([bfa3e12](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bfa3e12dc4a3abc1a1a860b4a318a210024b24e9)) - @medjedtxm
- posture P2 OS package CVE scanning (scan, data, SBOMs) - ([e475b97](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e475b97a7fe5d96c4234fd6b636d3c5654f33137)) - @medjedtxm
- posture P2 stored inventories and SBOM re-matching - ([c3d2f22](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c3d2f22efe2b6c451bd9e794fe299be3fee5f8f8)) - @medjedtxm
- posture P2 prioritisation (KEV, EPSS, SSVC, BOD 26-04 due dates) - ([4eebbb3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4eebbb36540e81f47b71a915ae7457df5cebd5c4)) - @medjedtxm
- posture P2 scheduled jobs (data refresh and SBOM re-match timers) - ([ada64bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ada64bb0f22730fd24856deb90b80aced2aa4a9d)) - @medjedtxm
- posture P2 scans from MCP (prepare/start, run queue, worker) - ([badeee4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/badeee4a2d603d2b04be5fd0b95d90ad63054423)) - @medjedtxm
- posture P3 integrity and hardening layers, IR leads export - ([18bfed1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/18bfed1f7b496f000ca342bc04858f6f0eb6a822)) - @medjedtxm
- posture OS end-of-life status from endoflife.date - ([213201f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/213201fb8e992131cfa24aafefcfdede2ce10366)) - @medjedtxm
- posture OpenSCAP benchmark scan (config layer) - ([9f5d4af](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9f5d4af972a0dae1558bafdf92e1c69ecb715884)) - @medjedtxm
- posture remediation plans and approval (P8 slice 1) - ([cc69694](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc69694e252b84718f25dfe6199d858e771fc1ba)) - @medjedtxm
- posture remediation apply and verify (P8 slice 2) - ([24ecb16](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/24ecb16de9222db8ec43bcc20c9eabb7d12ccca5)) - @medjedtxm
- posture rollback plans and MCP remediation tools (P8 slice 3) - ([673bd03](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/673bd03d02576bed5f8d39465c5db3eb950f9a61)) - @medjedtxm
- posture ring-by-ring rollout with soak (P8 slice 4) - ([69425ff](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/69425ffe2836d2eae06f0e775a9e392438939b3c)) - @medjedtxm
- posture configuration remediation of failed OpenSCAP rules (P8 slice 5) - ([8237980](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8237980392a2c4aef61258c426488e2bbc62781c)) - @medjedtxm
- posture network layer with nmap (P7 slice 1) - ([e78dc87](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e78dc879551105bc3be0af820277bb87118971e8)) - @medjedtxm
- posture network discovery of hosts in no inventory (P7 slice 2) - ([414312d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/414312d069fb2a3f2ba352897e84c5196e8b3ba8)) - @medjedtxm
- posture upstream MCP gateway with an OSV-Scanner preset (P5 slice 1) - ([071dd3b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/071dd3b1036d9d51a4b78abef0a396011c326c80)) - @medjedtxm
- posture content packs, Nuclei, and kernel/systemd/binaries/lynis scan layers - ([e781fb3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e781fb3bbb2d15fe36f9675baa6afe8295a6a8f1)) - @medjedtxm
- posture Windows OS vulnerability scanning (Microsoft security updates) - ([65c5096](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/65c509692c4850c680e9ca5eb74f2c67df5c00b5)) - @medjedtxm
- posture FreeBSD scanning (VuXML), no-TTY SSH, systemd < 250, python3-apt reason - ([36e6848](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/36e6848d146c3543c191a6e978802fa684fa27f5)) - @medjedtxm
- posture Windows config layer from HardeningKitty finding lists - ([bdda5fe](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bdda5fe7061898f661ab80e648deb2494bb4e71e)) - @medjedtxm
- posture operations and signed approval over MCP - ([e4fd715](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e4fd715e135f557db80fb5c242b93398f6593448)) - @medjedtxm
- posture scope import, IR-hold grants, tokens and setup apply over MCP, signed by a person - ([8df6235](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8df6235b3e27b228df97c7ce085097705761430a)) - @medjedtxm
- posture CLI and MCP feature parity, enforced by a test - ([a06f44f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a06f44fd89dedb6719b5de9334474d3f0b95277f)) - @medjedtxm
- posture Windows administrator checks through an opt-in audit identity - ([c0fe0ae](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c0fe0aef36e08ee0000d294f4df15bcc758bab36)) - @medjedtxm
- posture Active Directory layer (scan --layer ad) - ([76cf07c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/76cf07cbe10ddc01a8da82062129c09394f42a69)) - @medjedtxm
- posture Active Directory remediation guidance (CLI and MCP) - ([4afa6d7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4afa6d7486e0f6172bc9c70eaae361fe98b6857d)) - @medjedtxm
- posture AD CS checks in the AD layer (ESC1-4, ESC9, ESC15) - ([783c48e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/783c48e9fa9a36830a9f0c4df5c69d20c5574232)) - @medjedtxm
- posture imports PingCastle health-check reports - ([1aa7ba4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1aa7ba40c14a99c243a040492a83ebd2047d344a)) - @medjedtxm
- posture imports Locksmith AD CS reports - ([a807ef6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a807ef6cb5b1e30b576b0b1ccd95e8d0089625ad)) - @medjedtxm
- posture talks to the organisation's BloodHound CE - ([8c683bd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8c683bd271ba257c71d4c09588b194d9db741cab)) - @medjedtxm
- content packs may be release zips; SharpHound CE pinned - ([bcc9adc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bcc9adcb281c26d1fd3d646f41442410ff4be1b5)) - @medjedtxm
- posture collects a domain for BloodHound (scan --layer bloodhound) - ([bccf675](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bccf6759b062fd239bf3697373f75d0679d5d2b0)) - @medjedtxm
- posture assesses a domain in BloodHound (bloodhound assess) - ([72e3afa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/72e3afac050f492ac209e32a4518e5dc3486edc6)) - @medjedtxm
- read-only BloodHound questions (bloodhound query, lookup) - ([dc1bd21](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dc1bd21efe75b726344773fd366a8d7322b742ed)) - @medjedtxm
- signed offline bundles and setup --bundle (P9) - ([d8ef392](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d8ef39296a7c2d7b8e8b506afef010103894ab30)) - @medjedtxm
- vulnerability data in offline bundles (P9) - ([a9fe89a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a9fe89a1d9900dd3d96c69fc6b0e4d7f837673d2)) - @medjedtxm
- the execution-environment image in offline bundles (P9) - ([6ad1a23](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6ad1a23a6b16a16e6f1dceda8cd805721607e761)) - @medjedtxm
- run posture playbooks on Semaphore (P9, D1) - ([1da57d4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1da57d46f62ed1aec68e07156774d6b3acb54b57)) - @medjedtxm
- reach hosts in segmented networks through a jump host - ([413d548](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/413d548a49a37519aa03572300dff9c1b6e445ed)) - @medjedtxm
- export findings as ECS, CSV, OCSF or an HTML report - ([e48c080](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e48c0802dd4eba9e18186b4f7a399f7c298891ae)) - @medjedtxm
- webhooks: ledger events posted to the organisation's systems - ([6739f48](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6739f489dbbac9479897cf2931e45993ae767d63)) - @medjedtxm
- several teams on one controller (tenancy) - ([d04e250](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d04e25086ff4f58a787f4c8f497f64d73ce59e93)) - @medjedtxm
- export to DefectDojo (Generic Findings Import); scale harness - ([b7acc61](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b7acc61d94121ef966ff3b470d48bde05757409a)) - @medjedtxm
- IR <-> posture bridge: handoffs, the activity index, hunt annotation, posture context (P10) - ([045d599](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/045d59964f21c9d4d2d2f052add9c1ecf587392e)) - @medjedtxm
- change-ticket approvals (remediation.approval_backend: itsm_webhook) - ([ea1f273](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ea1f27323880e54da8fae8d912f2c460f4ec5302)) - @medjedtxm
- fleet views (scanners, host summary, exposure, CVE lookup) and Kibana saved objects - ([6fc25a9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6fc25a9bf4149405da517fd5b5cbdd326fd5852b)) - @medjedtxm
- exceptions (risk acceptance, VEX not_affected, false positives) with approval and a mandatory end - ([21b7e6a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/21b7e6a97879c8ba076d8d5a9be0908e99e4e04d)) - @medjedtxm
- SLA policy packs: PCI DSS v4.0.1 and the organisation's own mapping - ([b81b6bc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b81b6bc933340cbb0d31b72f4184aaa0d0d299ce)) - @medjedtxm
- AD guidance for findings imported from PingCastle, Locksmith and BloodHound - ([4f6427a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f6427a5d2fc702198b8a6f709621ec8ad30e086)) - @medjedtxm
- triage layer (accounts, keys, sudo, cron, capabilities, sockets, sshd) - ([826ddd3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/826ddd39c4014f1ac7c8aae554f9596c5e312f61)) - @medjedtxm
- target onboarding (plan -> approval -> apply) for Linux hosts - ([3a6395d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3a6395db219ca2f9b25ce871f860b9c9757f9681)) - @medjedtxm
- the upstreams setup step - ([68e9f05](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/68e9f0509cfbae11e8bc26e31edcf4254431a8b2)) - @medjedtxm
- LVM snapshots before patching (remediation.snapshots) - ([5433507](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/54335073977adb832607becc2341494151657365)) - @medjedtxm
- Trivy MCP server as an upstream preset (offline filesystem scans) - ([48c764c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/48c764cd22467a74e4a62fad8360e6ce2fb34010)) - @medjedtxm
- ComplianceAsCode content-mcp as an upstream preset (cac), in its own pinned environment - ([fcd2c84](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fcd2c8471ca0104032c16bca56ab52cef38eed07)) - @medjedtxm
- Fleet's fleet-mcp as an upstream preset (fleet), operator-built and pinned - ([3cb2988](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3cb298806073385dc4e4e10ae267ea5328889ae0)) - @medjedtxm
- Windows updates through approved plans (os_patches layer) - ([52483f1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/52483f1d9b80447c56fb15b5ba82c0d685eb15ae)) - @medjedtxm
- full software inventory with the Linux package scan [skip ci] - ([9b84d16](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9b84d16adf0fe8086e47cfdb50c925f1ea13fa6c)) - @medjedtxm
- every route to root judged by effect, not by program name [skip ci] - ([ec411b0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ec411b06577e023fbb8b436149d6e0c92f93769c)) - @medjedtxm
- file modes and unowned files against the packages' own record [skip ci] - ([4871b8e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4871b8e122dc405e39f1d0d61082fb0a60d86caa)) - @medjedtxm
- what root runs automatically, traced back to the packages [skip ci] - ([9fd410a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9fd410abc7436b556c9cf61d565f2afef3f5bac3)) - @medjedtxm
- benchmark scans send posture's pinned SCAP content to hosts without it [skip ci] - ([4ebcf21](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4ebcf21816ae111f3b161994126041bd54df889e)) - @medjedtxm
- onboarding installs OpenSCAP and places pinned benchmark content [skip ci] - ([058c526](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/058c5269006fc03713bcdd323531d64f31f21c30)) - @medjedtxm
- pfSense configuration in the config layer, judged from facts its own PHP reads [skip ci] - ([7ef2beb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7ef2beb2fd53bd15fcd8435fb8d31e957e3f23ea)) - @medjedtxm
- who may log in with no password, by effect (PAM stacks and trust files) [skip ci] - ([72219df](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/72219df439184b85b58047d04f4672cc1e6e187c)) - @medjedtxm
- Exchange, SQL Server and Office LTSC security fixes in the Windows os_packages layer [skip ci] - ([56decae](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/56decae5a4a5256c3e437aca9a4c373c07f62a7e)) - @medjedtxm
- start-stop-daemon, su, runuser, systemd-run and doas read through to what they run [skip ci] - ([14595d9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/14595d90d7926a9d751826740c9dcf52496abbbe)) - @medjedtxm
- Windows autostart check (integrity layer): entries read with Windows' rules, judged by signature and ACLs [skip ci] - ([0c3afbf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0c3afbf7646225fc4dd42723373092b3edb159db)) - @medjedtxm
- Windows autostart as the audit identity where a host names one; unreadable files are not unsigned [skip ci] - ([f3c85fa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f3c85facb5035902674ac1c0fd82f156795d942b)) - @medjedtxm
- cmd's start and call followed to what they run; Windows PowerShell's first operand read as a command [skip ci] - ([8a2f84d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8a2f84dc18c8707f6536b5ad06e843c14f29a292)) - @medjedtxm
- posture fixes what its Linux checks find, and every finding names its fix [skip ci] - ([e93d9b3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e93d9b39a79d8a4540569c0c8f8a0ba48d1390d7)) - @medjedtxm
- posture fixes what its Windows checks find: startup entries, permissions, the baseline [skip ci] - ([927ca44](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/927ca44cf64be018a612db8b6c254323fd5fbc12)) - @medjedtxm
- posture fixes what its pfSense check finds, through pfSense's own config code [skip ci] - ([67e45ea](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/67e45ea379c9db3fd0bfebc8ed2e9a1efc6c2275)) - @medjedtxm
- Lynis, nmap and Nuclei at full strength by default [skip ci] - ([250b0ad](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/250b0ad20450813c239cdc47570c1b5d2b97f7ab)) - @medjedtxm
- posture names accounts with weak or empty password hashes [skip ci] - ([f001429](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f001429783f954e36ec5465f27f96b3b869c657b)) - @Your Name
- posture flags interpreter autoload hooks that run at every start [skip ci] - ([3cbb9db](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3cbb9db6f756a9cfbf797183f4fb48808b4e2159)) - @Your Name
- posture lists keys in non-default AuthorizedKeysFile locations [skip ci] - ([665a58f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/665a58f91dee6db008b24597853b731448fd59f2)) - @Your Name
- posture flags packages held or pinned back from their updates [skip ci] - ([4c37f5c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4c37f5c7585b481befa430cdcadf1d2598d66056)) - @Your Name
- posture flags network services configured for unauthenticated writes [skip ci] - ([5f8a649](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5f8a6493e10017c81e2bc000cdd011af68375bf6)) - @Your Name
- posture quickstart — a first-run wizard that writes scope + answers and sets up [skip ci] - ([7c0a03e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7c0a03e1f19a750c6b8caaca7fd86608ef5a87ed)) - @Your Name
- posture export adds SARIF + XML, and an interactive self-contained HTML report [skip ci] - ([4ff5dd2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4ff5dd26b3b48a1d5c26d08dda90f1ef25ab7947)) - @Your Name
- approval request names the approver key to sign with (identity + fingerprint) [skip ci] - ([e192b40](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e192b407a2dde2813b66249a2f500a1b86d66974)) - @Your Name
- setup.sh ends with what is left for the user [skip ci] - ([0152d2d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0152d2dfa43f9101d7665a64bcc0a34fa91a06da)) - @Your Name
- script to add or remove the MCP servers in Codex and Continue [skip ci] - ([3995a6d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3995a6db4b415e90cb776e79656fbfb6c7fdae80)) - @Your Name
- posture Windows config + AD behaviour detection and remediation (#65) [skip ci] - ([275dc0f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/275dc0f32712e1ce1a7a33769f2c18a12e586176)) - @Thomas M

### 🐛 Bug Fixes

- **(ci)** the two new identity task files are tasks to ansible-lint; semgrep note on the flagged line - ([aef7bd6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/aef7bd677125595fde54711bc6b33bbfee28718f)) - @medjedtxm
- **(deps)** mcp 1.11.0 so one client's session cannot take the server down (#67) [skip ci] - ([371e9cc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/371e9cc383d49ac3420523211408aa19ddcdd651)) - @Thomas M
- posture Windows scans on a domain controller (NTDS keys, no Trivy data needed) - ([bc5ae94](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bc5ae9404e74f15cfa92496a9b20045e04c4d821)) - @medjedtxm
- posture AD layer, AD guidance and audit identity (independent review) - ([2e4b59b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2e4b59bff9e9353497bb1067fc2fbc1a7bce62e4)) - @medjedtxm
- posture approval gate, what is signed is what runs (independent review) - ([53e70c1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/53e70c17d3961b1cd7c10546743719f730e166f3)) - @medjedtxm
- posture gate review round two, CI green, bugs found by direct tests - ([a2a092a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a2a092a9778aa9664e063276141b47f8a5ba7613)) - @medjedtxm
- AD CS reads never retire findings on a doubtful read - ([49609ba](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/49609ba376b621f26f95cd41cef0c26b17f02b89)) - @medjedtxm
- a PingCastle report with a rule posture cannot use retires nothing - ([c82f804](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c82f8048a5c78ae01365c8e1e84dc35c0df6b0d0)) - @medjedtxm
- AD CS partial reads from review of 49609ba - ([629bda3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/629bda39049328c20f5a22c82ad849155fda5ce6)) - @medjedtxm
- PingCastle import from review of 1aa7ba4 - ([c03d7ca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c03d7ca0a86a9030f544e7826f1309127c523a8e)) - @medjedtxm
- an AD CS read that saw no published template is partial - ([ddc27fa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ddc27fa73e0ea2bfdab70ccde1a841fa9524ad78)) - @medjedtxm
- Locksmith import takes when it ran from the person importing it - ([25bfd06](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/25bfd062fc5224e598fcca547316c237837fdd36)) - @medjedtxm
- PingCastle dates with any fraction length on Python 3.10 - ([00139c0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/00139c019368b3c2de900f4c01c9c72f6450a0a8)) - @medjedtxm
- Locksmith run id carries the time again - ([629f628](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/629f6284f7d259378e7a1cf7a0981f5ef9862a7c)) - @medjedtxm
- an Enrollment Services container the scan account cannot see is an error - ([328cf7d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/328cf7d896c2915a8cd87d89eb31a1d0208b1b5f)) - @medjedtxm
- a blocked SharpHound is reported as such; collection_dir - ([e0e5e20](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e0e5e20b64f9add4b676927b85d2a64e28d9728f)) - @medjedtxm
- BloodHound review of 8c683bd..72e3afa - ([f5c0476](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f5c047651fe2a888b369b52fbaace3f28856666c)) - @medjedtxm
- BloodHound collections bound to the graph and rebuilt - ([0de173f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0de173f816000a87d5bdc1c9244863d92a759b4e)) - @medjedtxm
- BloodHound collection read as BloodHound reads it; query policy - ([34a599a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/34a599ae0dbc45f9a652211e658a6aeec0ac2ce2)) - @medjedtxm
- BloodHound ingest paths and legitimate output from review of 34a599a - ([c9f5c25](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c9f5c259bec9700ac72b2951b404a3677362ff9e)) - @medjedtxm
- NtlmSessions is not DCOnly data either - ([c976b24](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c976b24c46805cb17c58b875286f4d2796de27c3)) - @medjedtxm
- one-pass query tokenising and collection checks from review of c9f5c25 - ([4c37a8e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4c37a8e2d024f411910aeb6c84e8956bacd18c1b)) - @medjedtxm
- refuse \u escapes in BloodHound queries; the configuration root - ([ebadb88](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ebadb88eccb6672c530802bd975f632b11ec2c47)) - @medjedtxm
- keywords next to a quoted name or a digit in BloodHound queries - ([00054f2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/00054f23eec560bc2541747238602f93b894a2d4)) - @medjedtxm
- read BloodHound queries as tokens, as Neo4j's lexer does - ([f6e602c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f6e602c5a0361e000dcdde75a3f2238194970e32)) - @medjedtxm
- only the string escapes every Cypher parser reads alike - ([7e1f60d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7e1f60d036cc23c5f0fd3094bab803e23c0a34c8)) - @medjedtxm
- Windows paths in BloodHound queries; a number right after a dot - ([30c47f3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/30c47f3d02e524fc8a62cb82edb63178c9ccf800)) - @medjedtxm
- say to write 0.5 when a BloodHound query has .5 - ([d5c93ca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d5c93ca04b3d9f524c3f663edc725a52f8daee06)) - @medjedtxm
- setup.sh checks a bundle before installing anything (review of 1149ef3) - ([ea80a7a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ea80a7a33e359ce2b61bd1932a5058f33054762a)) - @medjedtxm
- setup.sh runs Python isolated (review of 71a9fae) - ([00dea60](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/00dea602196154f8dd57e52bb01824c813cc1f44)) - @medjedtxm
- setup.sh never reuses an environment as it stands (review of 00dea60) - ([7ec2f22](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7ec2f22734d1bee8b391162b9d34813732877f9c)) - @medjedtxm
- posture's own Python children run isolated; venv path hardening - ([ed98356](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ed98356552ab30910fef67798b648b808fe13297)) - @medjedtxm
- setup.sh with no absolute PATH entry; never empty a non-environment - ([eb2503f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/eb2503f591cced8aa18db1720461bb3a524e100e)) - @medjedtxm
- setup.sh compares resolved paths; / and unreadable directories - ([8cecfa2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8cecfa2870b619ea71ee30e9d3cbd94226da0319)) - @medjedtxm
- bundle data imports: dated, complete, clean refusals (review of a9fe89a) - ([6b29814](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6b298142e526e8779da871df78091bd7940aabf6)) - @medjedtxm
- bundle data import: zlib errors, any failure ledgered, amended feeds (review of 6b29814) - ([687e219](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/687e219b63f17364617e29eb41537a72b5c1aa6e)) - @medjedtxm
- bundle data swap with linked caches; equal-time replay (review of 687e219) - ([91070cc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/91070cc3ceef4096619e9ec0155b2de61e131525)) - @medjedtxm
- bundle data: name a stranded copy; no future fetch times (review of 91070cc) - ([3bff4b9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3bff4b9a88c28e6b62d15b549a5ff59ac86e66ea)) - @medjedtxm
- EE image archives hold one image, tagged only with posture's name (review of 6ad1a23) - ([392e9d7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/392e9d76f30fc478dbab6294fb84c6346afc4d11)) - @medjedtxm
- load a rebuilt archive of the one image, nothing else (review of 392e9d7) - ([29cc0d6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29cc0d6a00b5cf99e2d1eed59bdf4e08d50d994d)) - @medjedtxm
- linear archive and SHA256SUMS scans; layer names checked (review of 29cc0d6) - ([2513c06](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2513c06d478fdd72e5d819a00be28c9b82270f37)) - @medjedtxm
- Semaphore runs refuse a drifted project; tasks never left unwatched (review of 1da57d4) - ([03e19ec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/03e19eca219f172cc80cd3257157994ebb393ac3)) - @medjedtxm
- the drift check covers branches, build settings and vault passwords (review of 03e19ec) - ([cc7b1f6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cc7b1f67cae128f0c0ad4e4810a481db507df446)) - @medjedtxm
- sync sends a null working directory; runner_tag compared (review of cc7b1f6) - ([ff25d48](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ff25d48d51965473b853fd0b5ea1caa0caaeb180)) - @medjedtxm
- Semaphore drift: every field compared, from each object's own GET (review of ff25d48) - ([2d20705](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2d20705f5d8e08acb37094a85571b50e9028e410)) - @medjedtxm
- Semaphore runs check key types and their own inventory last (review of 2d20705) - ([e43ad73](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e43ad73c30b03012604b2e6c587b7d9a3e96f189)) - @medjedtxm
- jump hosts reach IPv6 targets; a name's zone suffix beats DNS (review of 413d548) - ([b6feba4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b6feba44b24c762d2b9eea260a4ce9adf4b05ea1)) - @medjedtxm
- exports stream, refuse to overwrite, ledger after delivery (review of e48c080) - ([0e5a72b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0e5a72be2e44713730055343cdd20707e190720b)) - @medjedtxm
- webhooks: most severe changes listed, one deliverer, bounded, skip and --now (review of 6739f48) - ([a7b6a6b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a7b6a6bf449856fde046f0b6bb072e6f3b9de8ac)) - @medjedtxm
- setup works on the team's home; purge and system mode refuse teams (review of d04e250) - ([5fee209](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5fee2095f425639d0979953ec7f8a274d5910198)) - @medjedtxm
- bridge: host text quoted, hunts excuse only the controller's own events (review of 045d599) - ([4b2071a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4b2071a8c773200d680dff3a8d2155ed569c64ec)) - @medjedtxm
- change tickets stay the only authority, and are re-read before every change - ([c1ea88b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c1ea88be7138526b44d169d752055298594af968)) - @medjedtxm
- a withdrawal is reported from the ticket's state, not its wording; the ticket lock closes on failure - ([6a50bf8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6a50bf8dd8eec0293d1f81b236546aad17a9c189)) - @medjedtxm
- VEX never widens past its statements; exception matching is fast; the approver sees the scope - ([b0b868c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b0b868cc2a5af656bfe0172f20f64244388fdb78)) - @medjedtxm
- exception enforcement compares with the store's own rules and reads the ledger once - ([e689d23](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e689d232eb6c2b0210cb818a031d3c41f97b39de)) - @medjedtxm
- imported AD guidance needs the tool's own importer; due dates for non-CVE findings; sort safety - ([a82e6c2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a82e6c2d0ec335cb4399c5a671f0df77dfa5f720)) - @medjedtxm
- triage reads what a compromised host could hide - ([07f16c8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/07f16c8a813742a002df9a16db0b3c1edd503f61)) - @medjedtxm
- triage second review: sudo tabs and host groups, cron launchers and scripts, unsearched homes - ([30b692b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/30b692b95482d7b7b8e094f974159a05bafa656f)) - @medjedtxm
- onboarding never writes in an account's home as root; scripts shown on every approval path - ([293e4a6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/293e4a6df1cbc3b8881228b16b87217570f88228)) - @medjedtxm
- a failed step counts as failed even when Ansible leaves the flag out - ([84688c7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/84688c73ff7cfb29a6ca07308f7797e8384a4e9e)) - @medjedtxm
- third review: linear cron analysis, shell blocks, no system accounts, CA only on sshd -T - ([3e8ac34](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3e8ac34bec1048197c8c3a2051307245d39719e8)) - @medjedtxm
- cron jobs behind a launcher before sh -c, flock/su -c, accounts checked first - ([4f1ed53](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f1ed53f4304975a8120dc85b2e1642b2b67a3d3)) - @medjedtxm
- su -s/script, env -S, flock long options, find -exec; -c only where it is a command - ([f678c57](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f678c574e45ef631159c063aee75d13c31bb0f57)) - @medjedtxm
- Trivy upstream: no network for remote modules, fixed-only, a cache per call - ([6775cec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6775cecf461317ce50d1d7e4fedb222a643988da)) - @medjedtxm
- cac environment check: manifest digest outside the tree, dirs and modes, base Python - ([73cd0de](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/73cd0de76ef259aaa022d493cf37ee2209595001)) - @medjedtxm
- Fleet upstream: token and binary read safely, strict URL, Trivy copy rechecked - ([747c7fd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/747c7fd2554563edbfaaae668067f26f9716ba80)) - @medjedtxm
- the binary check closes its descriptor on every path; fleet_url host and port checked - ([8e4ad1c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8e4ad1c41d73c3dc8be99f2cd09b5237f94b7aec)) - @medjedtxm
- Windows updates: Microsoft's roots pinned, account and build checked, one locked install - ([35343d9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/35343d91136ca4a406dd6c946b7587827a3af865)) - @medjedtxm
- Windows plans: apply and rings look up Windows hosts; plan views name the update - ([280b6ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/280b6ac957ab3b3ec2da4d544e018f09e3fa7f59)) - @medjedtxm
- a Windows apply runs with its own limits; stale update folders removed first - ([3d3e850](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3d3e8505fcbcc46bd0dd0cebcd4735b5a354f625)) - @medjedtxm
- the Windows update's chain is built with the certificates it carries - ([a449476](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a449476a77733af680039bb8f8668fafb12f2d65)) - @medjedtxm
- the update's certificates are read from its signed-cabinet block when Windows does not import them - ([8fe27f9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8fe27f9738ecddcf1345238e9c8253e815627d8d)) - @medjedtxm
- the Windows update's chain must be sound; only stale update folders are removed - ([1942eec](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1942eecaf2ab38c9c4f78b201550337a8ee8eb15)) - @medjedtxm
- a Windows update is installed from its .cab packages (DISM refuses a .msu online) - ([05a3806](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/05a380673d1bebc9fccd3b7f8d7bd3246fe45158)) - @medjedtxm
- verify re-scans a Windows plan's hosts with the os_packages scan - ([20e7763](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/20e77637c3a016c09abd4bedd6be87e3fce566a4)) - @medjedtxm
- one Microsoft signature check for the update and each package; partial installs reported - ([ef756d6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ef756d6063776c4c30744fd9a1fa012d48e14c69)) - @medjedtxm
- the IR posture tools have CLI commands; Semaphore runs keep the runner's rules - ([15e1fa5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/15e1fa52ce1edb2923eebf55b45dedeb4eabc0d8)) - @medjedtxm
- handoff input is checked before Elasticsearch is asked; no private plan names left - ([97fbae3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/97fbae3b12f53166c559f3efedfcce520a8084b7)) - @medjedtxm
- every path setting refuses ~name/; the last plan phase names go - ([a3f79fa](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a3f79fa3ed603bfaa90519da71994c63800a7225)) - @medjedtxm
- the remaining path settings refuse ~name/ too - ([6104254](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6104254341748c5f8518a18a21421326339d0db2)) - @medjedtxm
- ~/ in a CA bundle is the operator's home; setup refuses ~name/ cleanly - ([592c849](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/592c84942b7df941290a651422460d3b1df0a182)) - @medjedtxm
- setup answers refuse every ~name/, as posture.yaml does - ([55174e5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/55174e5d5656228e8907883e48cfb80c695bf37c)) - @medjedtxm
- ./~name/ is refused too; setup with no home directory is a config error - ([a985ed8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a985ed88ad958eddce70bc903b265700e68014e7)) - @medjedtxm
- a child domain is not partial for want of the forest root's admin groups - ([0a70d3e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0a70d3ebc5f3adf590c3bbedaf04b1097cd0818b)) - @medjedtxm
- an empty forest-root value reads as the forest root (fails safe) - ([bd78b4d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bd78b4d8ff7829ad7a0ea437e42d26f422c4d548)) - @medjedtxm
- a BloodHound collection is checked in a memory-limited child process - ([a50efeb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a50efeb6f0f847ee91007dd44ab2d05f13e89dd9)) - @medjedtxm
- the BloodHound check's answer is bounded, not only the parse - ([ba55bad](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ba55badc26b8aa92c910879a00e8bcb3fdd30b32)) - @medjedtxm
- one host's BloodHound collection can never take the layer down - ([4c15a0b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4c15a0bf258f293310ce0ab04f87f5ffe581ae11)) - @medjedtxm
- a host's own output can no longer stop the BloodHound layer - ([6ae28dc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6ae28dca41af49d8cf03f1cd25c9af78bb70b154)) - @medjedtxm
- only exact trust copies are dropped; a later round's failure keeps earlier rows - ([d26f4f3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d26f4f3ef80df5254a632557712d011d12c3320d)) - @medjedtxm
- names posture checks are ASCII, so Python and BloodHound upper-case them alike - ([1106d31](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1106d3167a1b87dfec498040cf751c03e449664f)) - @medjedtxm
- what posture checks in a collection is exactly what BloodHound receives - ([8bcdc88](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8bcdc88d6a9a087c6b1ebb6290a2a65b797174ad)) - @medjedtxm
- a child domain's collection leaves out the root's Enterprise DCs group - ([9f6462c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9f6462c0e0440900ac651568684d6a2c17e69609)) - @medjedtxm
- a real child-domain collection passes: the root's well-known groups are left out - ([6236dfb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6236dfb3e15bdbd8a0153b6a17b984690e8dc6e2)) - @medjedtxm
- a VEX path that is a directory is refused, and its file is closed - ([06e84eb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/06e84ebeb77c9e2a398bd6410d017f65ee551d5b)) - @medjedtxm
- a Match in an included sshd file ends with that file (as sshd -T reads it) - ([c694078](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c69407883f3f78a52ebd1eebc45bdef7d8e50b52)) - @medjedtxm
- every regular-file reader checks the type before fdopen (one helper) - ([055c305](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/055c30551c6f8890cf31854094f4ffb587515562)) - @medjedtxm
- the three readers 055c305 missed use the regular-file helper too - ([c438063](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c438063f7936753ca064e035f4625ccfee4584d1)) - @medjedtxm
- sshd includes are read within a line budget; keywords may hold digits - ([595ce1e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/595ce1e561f7fafa5bd0a8697f4d580a99ba2331)) - @medjedtxm
- sshd reading is bounded by work, unread includes are gaps, no default on a partial read - ([5a5b646](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5a5b6463871e613ccaeeba1459c078a692943a79)) - @medjedtxm
- sshd Include read as glob(3) reads it; each file parsed once; collector gaps keep defaults out - ([de2ee47](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/de2ee47987172ee81d90c2c1449ee0d97acacaef)) - @medjedtxm
- sshd_config read with OpenSSH's own word splitting and glob; Match all is for everyone - ([fc5465a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fc5465a74ba3b09a62f4a4d31f3ab18c1ac8fa4f)) - @medjedtxm
- sshd read exactly in a plain subset, a gap outside it; matching in linear time - ([748cee9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/748cee943a2a5e3d46d73b6845f7ec060900e670)) - @medjedtxm
- no crash on a stray drop-in; NEVERMATCH sticks; bounded glob; Match criteria; SUSE - ([315377e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/315377e5cbb17674162f42fe422f7e5fa9f46e01)) - @medjedtxm
- one host can neither stall nor stop triage; sshd read once a host, in its own module - ([84c68a2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/84c68a259e2f43982d38171616d57822b9ebf656)) - @medjedtxm
- each host judged in its own process, bounded to 3 s and 512 MB - ([9aafae8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9aafae80eef3ad55d575d8104405c1ea51cae203)) - @medjedtxm
- bound a host's judgement by processor time; a host with no process fails alone - ([95cb9e8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/95cb9e85647b5b80ce1a47e1bbd89a325e962ee4)) - @medjedtxm
- local CI matrix environments live in the checkout, as posture setup expects [skip ci] - ([fd12420](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fd1242019ab5d3ef0ac017d0edcc67d3e2077653)) - @medjedtxm
- a host's processor time grows with what it sent; no process ends the run's forking - ([73eb8d4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/73eb8d4a6edd0aa18b9431bf2cfe1e37bd55363e)) - @medjedtxm
- a host's processor time scales with its largest output, at most 21 s [skip ci] - ([cebb787](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cebb7873bf079750750eb4850b788caaa6a43df2)) - @medjedtxm
- apt plans read lines with several dependency notes [skip ci] - ([13d2eca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/13d2eca2128eae18542e2ed0b48daf4a32ab3780)) - @medjedtxm
- the software inventory cannot break a scan or retire wrongly [skip ci] - ([e9fd1d1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e9fd1d13fd3fb07e6bd20ed31ba22597bfdab715)) - @medjedtxm
- application findings in their own batches; second review fixes [skip ci] - ([1d994f5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d994f5a468a3b394c0a7e7824ec98c6c5b556e5)) - @medjedtxm
- honest batch summaries; hold notes kept; ionice never blocks [skip ci] - ([55db3df](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/55db3dfccd523e3dc83a812c3edac31273cac822)) - @medjedtxm
- one status rule for scan and rematch summaries [skip ci] - ([0bf5c5b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0bf5c5b64f9a4ba5dffb8572cde8381abcf61e98)) - @medjedtxm
- judge sudo's own reading of its policy, not a second parser [skip ci] - ([93c0b15](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/93c0b153e6f1a6b9bf8fc5f7f73ac04b0f1ba9cf)) - @medjedtxm
- package modes and sudo reading trust nothing a host says [skip ci] - ([f2b903e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f2b903e6cf1408f09ecc3bee28cc6855aca80fce)) - @medjedtxm
- the autostart check looks up exactly what it needs and says every limit [skip ci] - ([8155952](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8155952e3e77504e3f8fc2ce27a9ca974584e269)) - @medjedtxm
- bounded lookup plans and every odd name or missing list a gap [skip ci] - ([81f7757](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/81f7757e186efaa298f5eb531b61d3c857f93ec2)) - @medjedtxm
- one budget where references are made, and no host path can fake a line [skip ci] - ([473fdd0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/473fdd08733bb79759a5bf8f5d61690450c83fde)) - @medjedtxm
- exact names, paths not there yet, and listeners tied by socket [skip ci] - ([af55c38](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/af55c38197f258712f4d29f306a92eb5b6be6e0b)) - @medjedtxm
- scripts read as the shell reads them, and no code hidden behind options [skip ci] - ([644a5f5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/644a5f5f69c65df78dfa851c516a248e6d260dda)) - @medjedtxm
- scripts read as the shell reads them, in bash's dialect and dash's [skip ci] - ([77aa67c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/77aa67cf491b9905bc34947270af9258fff9328e)) - @medjedtxm
- the shell reading bounded, and no command hidden behind descriptors, cron input or variables [skip ci] - ([ae1869d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ae1869dc1a62a79376163f6b6b82982a3df120b6)) - @medjedtxm
- what the shell reading cannot be sure of is said, never guessed, within one budget per entry [skip ci] - ([e220ad7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e220ad7622b576dc955b17e323761747f1ddfe02)) - @medjedtxm
- every value, folder and PATH a script may use, in bounded time [skip ci] - ([888e233](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/888e233feb123e0347222a3e4dd4b58f83a22677)) - @medjedtxm
- eleventh review: root prefixes in one pass, builtin names found through launchers, bounded state [skip ci] - ([8dbd43d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8dbd43d6a9faba5b02900e216c73235108be03d1)) - @medjedtxm
- packages Syft records with only a CPE (WordPress plugins) are matched [skip ci] - ([e16a154](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e16a154ccfed43fd84542f327b41022faea8ea6e)) - @medjedtxm
- pfSense rules read as filter.inc reads them; facts in any shape never raise [skip ci] - ([d7ba363](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d7ba363450b95a56decb1601b9ef38e228143a59)) - @medjedtxm
- pfSense hashes tried only in the formats pfSense writes; full port ranges and floating any judged [skip ci] - ([ae2e3f9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ae2e3f9a041dbedd8c352a14a0073a0b104d0ede)) - @medjedtxm
- trust-logins review: no crash on odd lines or digits, bounded stacks, said limits [skip ci] - ([1b7f521](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1b7f521376bf9f85a3aaa30f7ef0693a7b1a45d7)) - @medjedtxm
- annotate the shared PAM reading state for mypy [skip ci] - ([3bc4e6e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3bc4e6e10fb1f3a6b7c36bd3697c30300bf4468f)) - @medjedtxm
- trust-logins re-review: files expanded once, readers per path, jumps up to INT_MAX [skip ci] - ([a5c92f7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a5c92f7708ca41d26bf4a8268be7b8a54e4869a3)) - @medjedtxm
- PAM jumps stored normalised, the expansion cache neutral to the budgets, trust readers per file [skip ci] - ([51424a5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/51424a52f51019dbc83ead93c1162371248b5add)) - @medjedtxm
- judge's readers are tuples in its annotation too [skip ci] - ([1d62a5f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1d62a5fa211417ed67aa4237c4cad56076ef940d)) - @medjedtxm
- five more ways to hide a command from the autostart reader [skip ci] - ([f422dce](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f422dce3861f02814895591e6c33d6bacd87d2df)) - @medjedtxm
- past a launcher, command still runs its program (RHEL ships it as a wrapper) [skip ci] - ([496f07e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/496f07e5db221ad880ee34db1802901d5e6fac9b)) - @medjedtxm
- launchers that hand their words to a shell make exec and builtin the shell's own again [skip ci] - ([0a8f1bf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0a8f1bf8e627b5f5de41c610308c1d7e2f99bce9)) - @medjedtxm
- sudo's --shell by any prefix getopt takes, option clusters letter by letter [skip ci] - ([4c02169](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4c021699d335c0291f31c8ac6f51a3f6a76351dd)) - @medjedtxm
- watch's -d and -q as procps-ng reads them [skip ci] - ([9cb1742](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9cb1742251eb7c2985aac4b7b2c13a626f906983)) - @medjedtxm
- no apostrophe in the Windows OS collector's free-form text; every free-form Windows command is split as Ansible splits it [skip ci] - ([6502da3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6502da39ec686d8bd42a330bea58ddf0d38b3a65)) - @medjedtxm
- SQL Server lines by Microsoft's own names, the highest fix of the newest release, Windows-only patch plans [skip ci] - ([f8d5bfc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f8d5bfc0c41aebc18da5cde0d9cdc2f23cdcfce0)) - @medjedtxm
- annotate the parser's rows for mypy [skip ci] - ([3e605f2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3e605f22410f4aac3eae593e740f3655eff2ae12)) - @medjedtxm
- a GDR instance newer than the data stays on the GDR line; SQL findings keep one name [skip ci] - ([b7422f6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b7422f6cd2ec06a27adf1c9414c40f24ac983886)) - @medjedtxm
- a port the version scan cannot name is named by nmap's own port registry [skip ci] - ([96c4817](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/96c4817bc4abb3ab330eacea9860caf9df2d9566)) - @medjedtxm
- a service named only by nmap's port registry is a low guess [skip ci] - ([db6ac44](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/db6ac44821f7703f044dae23a34d86623e4005ab)) - @medjedtxm
- review follow-ups: posture's own errors through the host guard, values after a cluster, refused nmap names [skip ci] - ([0116ef8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0116ef81bc7e2cd14c660ed8c12379715156f4d2)) - @medjedtxm
- a service's Exec line split only at its start; the integrity log under posture's logger [skip ci] - ([185b5f6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/185b5f6abd425c4777eb28fd5e453ca99f87be5f)) - @medjedtxm
- a service's first word read in one pass with shlex's own rules [skip ci] - ([d019bc0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d019bc0fda1a194ed7c5232708b9d861311a431c)) - @medjedtxm
- launchers read through as an addition; main's reading of every command is kept [skip ci] - ([639548e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/639548e02fb7f5dd1ae05657f995210083917766)) - @medjedtxm
- runuser's -c read as code only in its su form [skip ci] - ([7403bac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7403bac1125a6a28f8007cce821e5cba9ab898c2)) - @medjedtxm
- pfSense read as filter.inc and auth.inc have it: ports, aliases, floating values, types, admins, expiry [skip ci] - ([2347fcb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2347fcbb6e64b9a9557c6c997d4b0b91649e5921)) - @medjedtxm
- pfSense ports as filter.inc's rule check has them; expired uid 0 still reported; alias text capped [skip ci] - ([f849173](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f84917393e38df2653055d7da70979d4ee9c3446)) - @medjedtxm
- the pfSense reader runs on PHP 7.3 and 7.4 again; the crypt clock starts at the accounts [skip ci] - ([4b76637](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4b76637a6567a81e682ef4b9f7a0e469e6d141ee)) - @medjedtxm
- Windows autostart as seen on stock Server 2022 and 2025 [skip ci] - ([9548feb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9548feb4bb4973aa6a9913f0bb3f896503b92836)) - @medjedtxm
- Windows autostart review: bounded planning, task cache bounds said, held files, profiler switches [skip ci] - ([49a670b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/49a670bd439d8cfef81b1a7e6caf4e90cb22700b)) - @medjedtxm
- a WMI consumer's template is its executable's command line; held descriptors and folders [skip ci] - ([6d4afaf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6d4afafccc27618c01ca7ba01c55c17520ffb174)) - @medjedtxm
- a WMI consumer read both ways (cmd /c batch files), held folders keyed by their findings [skip ci] - ([969af7e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/969af7e8c03296028d8e1ded5bfd2a4895413fad)) - @medjedtxm
- .ps1 paths in one pass, one environment value per name, WMI templates read as their programs read them [skip ci] - ([17de451](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/17de4515f02ded877209a3165d870c54b271777c)) - @medjedtxm
- environment expansion bounded to a command line; overlong paths said; PowerShell 5.1's first operand read as a command [skip ci] - ([9a6c9c5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a6c9c5e57182ee5d009d6da326c9caae1fc32d8)) - @medjedtxm
- Windows command lines expanded once; every path bounded where it leaves the reader; the PATH search once per host [skip ci] - ([b54a5e9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b54a5e9677b392a7970db8c34345e8c9d9461f0a)) - @medjedtxm
- the Windows judge counts paths as the plan does and judges every entry's own key [skip ci] - ([5b6f22e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5b6f22eccb1f949ac2426525576fb302ea4a3479)) - @medjedtxm
- past the plan's cut, a target already looked up is still judged [skip ci] - ([69abd66](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/69abd6641938f2e961ccbb7c793fc79e372811a7)) - @medjedtxm
- CPE-only packages named as Syft recorded them; non-ASCII names keep their path; UNKNOWN versions left out [skip ci] - ([ecab9a1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ecab9a1a3ea3bd9536537c416805a6fad2c829a1)) - @medjedtxm
- a CPE-only package without a location is named as Syft recorded it too [skip ci] - ([b284765](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b284765408f9d3e52e044ccc8260904b2764051c)) - @medjedtxm
- start's title found anywhere among its switches; glued /D values, /MACHINE, start/min and call start read [skip ci] - ([dc8a6cc](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dc8a6cc1d64b2b689e1cc43955723bbf0cd5c362)) - @medjedtxm
- cmd's /c and its separators found in linear time [skip ci] - ([fac23c9](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fac23c931042f6966c8a5cec38103591080162d2)) - @medjedtxm
- Linux host fixes never act on a swapped file, never cut posture's own way in [skip ci] - ([86b132f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/86b132f6b064a728d519d548a60e0a2ff0de693c)) - @medjedtxm
- Windows host fixes: ASCII scripts, nothing beyond the stated change, undo only what was done [skip ci] - ([75da5b3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/75da5b3a2d23ad212958cc37efa9d3312528b03f)) - @medjedtxm
- pfSense fixes: the rule still found there, by its tracker, undo only what was done [skip ci] - ([26a4dc7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/26a4dc76c003ab590d46c3ea8abdf1a282aa88c2)) - @medjedtxm
- Linux host fixes move only inside the folder checked, keep every password login [skip ci] - ([50a966d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/50a966dab4a3ae1a1b6b52e0affcff17161aba05)) - @medjedtxm
- Windows host fixes: a replaced program put back, a file held from hash to move [skip ci] - ([164e4ca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/164e4caf689f1f035a0592158b79321c5e013e06)) - @medjedtxm
- pfSense fixes never cut posture's own way in; receipts before changes [skip ci] - ([e692eca](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e692eca98954da659306b49e781d4a67730aea4b)) - @medjedtxm
- PAM edits keep every password login: each password module judged on its own [skip ci] - ([ae63343](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ae63343d7021b31b3fa91bf286dc37e28682cd6a)) - @medjedtxm
- Windows quarantine pins its folder both ways; folders made closed; .bat fixed [skip ci] - ([4bbe6ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4bbe6acc2a9d8855fc778d485785ead755cb41e3)) - @medjedtxm
- pfSense finds its SSH session past sudo; a VPN session is never cut [skip ci] - ([d0115db](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d0115db9ce0218e116b3cfecfc8b01cbb79e6b5c)) - @medjedtxm
- Linux PAM edits keep every jump; caps by name; reinstall when a version is gone [skip ci] - ([ad53269](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ad5326984e699519f236535a151f29b31f283273)) - @medjedtxm
- Windows undo trusts only its own records; an entry changed only if Windows reaches the file [skip ci] - ([d1eae62](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d1eae627f91380d44aa492d23b933396abf9b7ea)) - @medjedtxm
- pfSense: only an assigned, non-tunnel interface is not posture's way in [skip ci] - ([0905b94](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0905b94f32b67f3aaea9b87a8f0672d4bc805add)) - @medjedtxm
- Windows planner: the entry index's type; the test uses the Run key constant [skip ci] - ([19ede73](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/19ede7350aa2ad67abc265d628c65e139834f522)) - @medjedtxm
- PAM module edits never empty a service's account or session stack [skip ci] - ([e27fecf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e27fecf0d3089ee1365ee1dd83d0f7cfd4b2e03b)) - @medjedtxm
- Windows writes only DACLs; the undo re-reads inheritance in the file's own folder [skip ci] - ([0701966](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0701966c2fb537fd24ade4e86d0bd0ebfe6c51c3)) - @medjedtxm
- PAM module edits judge account, session and password stacks as libpam runs them [skip ci] - ([8f54bc4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8f54bc41c326fa1c69127cfd3c02c63a686b5e09)) - @medjedtxm
- Windows keeps the program of one account's own logon shell [skip ci] - ([0820765](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0820765f94a7682f7d20cd326c033da0566273d2)) - @medjedtxm
- PAM module edits: non-auth lines only when optional; directory modules judged one by one [skip ci] - ([29da52d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/29da52df10987748a15a34b5cc88771f5789b5cd)) - @medjedtxm
- Windows: an account's own shell value never shields a program another entry starts [skip ci] - ([4dda54f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4dda54f09c844cb3e81aebd07f80d8d95e38abec)) - @medjedtxm
- Windows: a kept program Windows protects is still put back in place [skip ci] - ([e5a27f1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e5a27f12f8c9f0909d00d730b54a024ecb3d71ac)) - @medjedtxm
- PAM module edits: a changed non-auth stack must pass with unknown modules doing nothing [skip ci] - ([f1df042](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f1df042a6a431a163f5c94b0078200ada8d9ac53)) - @medjedtxm
- PAM edits judge a changed stack per account; the reinstall fallback upgrades [skip ci] - ([acadd64](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/acadd6438fd227649019fd4ef411fb82ea624689)) - @medjedtxm
- the plan says a fallback upgrade may upgrade the package's dependencies too [skip ci] - ([4330bb0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4330bb0ad8bdfb850f2fa182b3aa4ebad4c1fcf3)) - @medjedtxm
- the reinstall fallback runs when apt says the version cannot be downloaded, whatever its exit code [skip ci] - ([9010082](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9010082b7de5fd8192c9b01dedf6605951c16561)) - @medjedtxm
- on a domain controller the audit run's files are checked as the administrator [skip ci] - ([360cc05](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/360cc05d2a3acd5c42c6ac3d963fcdcc3bb5ad6f)) - @medjedtxm
- the audit run's paths are checked as the audit identity only; an empty plan is complete [skip ci] - ([7e526e0](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7e526e065765ceaaaa5e19ab0f0e9c2e16866ab6)) - @medjedtxm
- a host nmap's timeout ended closes nothing; Lynis without root closes what its tests cover [skip ci] - ([69b80cf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/69b80cf84c7836653097a974d759d1be8cd073da)) - @medjedtxm
- a Lynis finding a root run raised closes only from a root run [skip ci] - ([d0b4b66](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d0b4b664eb83f258280e21f919a992a11cd23ad8)) - @medjedtxm
- Lynis without root carries forward what it cannot judge and closes the rest [skip ci] - ([d77cd2a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d77cd2ab90be23e62d693cd718d541bad035ebfc)) - @medjedtxm
- a root Lynis finding stays a root run's; carried findings say so; the scan's expected time is logged [skip ci] - ([59a159c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/59a159cb8c5ae272f2bf82f864d7e1db7aee3f0d)) - @medjedtxm
- a root Lynis finding stays a root run's only when it stands for several objects [skip ci] - ([029da7a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/029da7a055a5bb4fd300ffaa10e05333ee291a06)) - @medjedtxm
- a root Lynis finding passes to runs without root only when they report exactly the same [skip ci] - ([87bb280](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/87bb28050304060c7e8e13a06859d481d6f8f26f)) - @medjedtxm
- Lynis reads a stored finding's title and advice where the store keeps them [skip ci] - ([0b34e13](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0b34e13046733a2ef59c842ae776eefe217faf57)) - @medjedtxm
- a Lynis finding that stays a root run's keeps the root run's title [skip ci] - ([197c659](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/197c65962c8b926e28f3f023baef5279ff9f8c2d)) - @medjedtxm
- Windows never narrows a folder only for programs that move out of it [skip ci] - ([0f4b9d5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0f4b9d556fa503e26b3a4b4bb5e044f76431fee5)) - @medjedtxm
- Windows never narrows a folder every user may write by design [skip ci] - ([4e056df](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4e056df6e88e57c603ea92788697d927c4c3a515)) - @medjedtxm
- a shared folder in the machine PATH is named as such; Public\Desktop stays fixable [skip ci] - ([dd3aaeb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dd3aaeb1836087913c831366fbe17b0a76c43ab1)) - @medjedtxm
- a Windows task is disabled in its own folder, not reported gone [skip ci] - ([2c2d477](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/2c2d4778539656ed80a652277520f08352505f94)) - @medjedtxm
- the approver sees which task a plan disables; no guessing a task's folder [skip ci] - ([25b4939](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/25b4939167c19a28ad64c61bac69417c745d3d1d)) - @medjedtxm
- the approver is told a Windows fix is PowerShell, not bash [skip ci] - ([0363411](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/03634119240e1c81649f11577a2ffef4a88dc748)) - @medjedtxm
- an onboarding plan shows as a table; approvers see Windows and pfSense scripts [skip ci] - ([e65cef1](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e65cef127d1cfe91953615823e73b51ee01d703d)) - @medjedtxm
- stdio MCP servers log to stderr, not stdout or the terminal [skip ci] - ([4e45146](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4e45146fdd58b2576ab5f27c69e70c9a387921f2)) - @Your Name
- address review of the detection rules [skip ci] - ([d655b7f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d655b7f3072ed091681880d2884a5b70e2d6c66c)) - @Your Name
- close rsync false-all-clear and inverted hosts-deny from branch review [skip ci] - ([1ead047](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1ead0470749dbba46bf83820c477e6bdcb475cd4)) - @Your Name
- guard quickstart validity-days input; test apply-path namespace + real scope parse [skip ci] - ([51b9a36](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/51b9a366aef612238b502c3247241ed97183b486)) - @Your Name
- XML strips XML-invalid control chars; HTML normalises severity (pre-merge review) [skip ci] - ([3778112](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/37781120ff680532fbf133cd8994d59e76be960b)) - @Your Name
- fingerprint() returns '' when ssh-keygen is unavailable (display-only, never breaks the request) [skip ci] - ([c24a66a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c24a66adba1325d51d657c739b37b2e33d21ebac)) - @Your Name
- quarantine scrubs a dangling /etc/ld.so.preload line (undo restores it) [skip ci] - ([a31ef1a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/a31ef1a2339a7a63db3aad6d986d3944e5d8ea99)) - @Your Name
- scrub works for a single-line preload; undo restores per-line (review HIGH+MEDIUM) [skip ci] - ([24375f4](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/24375f4371fe41ab8357f46e2198c8c4fcef1157)) - @Your Name
- HTML report header no longer overlaps the first row (drop broken sticky header; toolbar stays docked) [skip ci] - ([da8a62f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/da8a62ffd76f1a0521b6c7d4408bd0be082ef2a2)) - @Your Name
- next-steps reminder reads the home setup used, with accurate advice [skip ci] - ([fbc6361](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fbc6361cc73fc365a2528f4db21e6e79921a03ce)) - @Your Name
- next-steps re-run command reaches the same home; merge hint for posture.yaml.new [skip ci] - ([44c39a6](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/44c39a63d70b9dac473bfa9865115f9baf8447e2)) - @Your Name
- mcp-clients never prints secrets, keeps entries on failure [skip ci] - ([5970330](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5970330f063dda391cebd3a92c96df17dfd9bc15)) - @Your Name
- posture removes an extra user id 0 account (opt-in) instead of locking it [skip ci] - ([b66b499](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b66b49976366ab87c7ac2f1f3c64032ca8c7e4fe)) - @Your Name
- uid0 removal keeps SELinux labels, skips duplicate names, survives halfway steps [skip ci] - ([9a7f227](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9a7f227d56e118048f3226e45d982909762efe32)) - @Your Name
- posture keeps a file's SELinux label when it edits or puts it back [skip ci] - ([06fc18b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/06fc18bc33b64a1f5fddde189958cdf4566ab97d)) - @Your Name
- MCP server and reports make every hunt use ATT&CK, Pyramid of Pain and Diamond Model (#66) [skip ci] - ([73291ac](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/73291ac64cfb8ceb7e5b32858c5d53b652b0a1dc)) - @Thomas M

### 🚜 Refactor

- holds.identifies: does an IR-named host match an inventory host (shared with handoffs) - ([dc4fe0b](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dc4fe0b226de349169d6c841b83fa28a89819216)) - @medjedtxm

### 📚 Documentation

- update CHANGELOG.md for v0.6.0 - ([4f47798](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4f47798cb1509ccb0edfca74bae2d358f13f137a)) - @github-actions[bot]
- add CLI-MCP parity implementation plan - ([e20c806](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e20c80608fad7c547fc5afe17d848100278258b6)) - @medjedtxm
- posture user guide; no references to private design notes - ([f1c147c](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/f1c147c86359fe80f6720e79431e291be0d46f28)) - @medjedtxm
- how setup.sh treats an existing environment - ([182b412](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/182b412e4b5f56c4a4e104b671992f5f0477d88a)) - @medjedtxm
- how setup loads a bundle's execution-environment image - ([243e4c7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/243e4c7f9207e6e4aa9f8bc0545b7a93ae1725e3)) - @medjedtxm
- air-gapped sites: every source from internal mirrors (tested on a network with no route out) - ([59b2e42](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/59b2e42e8e4d9e48c12644e1ba192eaf24fe5e63)) - @medjedtxm
- every selector help names handoff:<id> (the hosts an IR handoff names) - ([d7a419d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d7a419db610510d6e10a75c17b92731d9ebaee4d)) - @medjedtxm
- Locksmith re-import behaviour stated as it is; the AD CS group set and partial reasons in full - ([fcd4217](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/fcd42171c857bc3c6d750f8b7b9fe3e2047c6a39)) - @medjedtxm
- plain names for the triage layer and for team homes [skip ci] - ([78c4719](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/78c4719318dd304362978f1e3cbb9fd3073a6e8e)) - @medjedtxm
- SQL Server's line rule in the module docstring; tests for a CU-only major and both parser orders [skip ci] - ([ca23d7e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ca23d7e46c8557f94b2789459c0d097a3bdc02a3)) - @medjedtxm
- a major with only one line in the data puts every instance on it; the CU-only test pins the name [skip ci] - ([1082a07](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1082a071228005cb4ffe018bbce01d4a84639e34)) - @medjedtxm
- the autostart reader's known limit, in the user guide [skip ci] - ([be59430](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/be59430a0f61fecf8a04ddcf9fe3613af939a4b5)) - @medjedtxm
- the known limit says what watch reads, and that the cron folders are read [skip ci] - ([9e89855](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9e89855358c6059e4c1b4472de659543c44f1e33)) - @medjedtxm
- posture fixes: what each platform's fix checks, and what it leaves to a person [skip ci] - ([b60b13a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b60b13ac5602168a23764f8bbad66863b925700e)) - @medjedtxm
- posture fixes: round-3 safety rules (sessions through tunnels, PAM logins, quarantine pins) [skip ci] - ([13a68dd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/13a68ddcd7787f2311c81ee5d01282e843e1b1e1)) - @medjedtxm
- posture fixes: PAM stacks read as libpam runs them, reinstall fallback, Windows DACL-only writes [skip ci] - ([77020cd](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/77020cd495e9372f9d0dc0bf53b8076a5fdae3a5)) - @medjedtxm
- document posture quickstart in README and POSTURE.md [skip ci] - ([3e36f58](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3e36f58c069d86854a117d4009395c8e4898d867)) - @Your Name
- CrowdSentinel + Posture architecture diagram in the README [skip ci] - ([da69d22](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/da69d22e71f663af9db71c62882c0268da4eccc2)) - @Your Name
- correct the architecture diagram's claims [skip ci] - ([5997630](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5997630c9df085eb47a568431961a01434a4cf01)) - @Your Name
- diagram wording from the second review [skip ci] - ([b014d2e](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b014d2ef5ca69f6c7599ba92c490638430f4f418)) - @Your Name
- README architecture diagram uses public raw URL so PyPI render resolves [skip ci] - ([ff6b1bb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ff6b1bb6d5cdd7e944c9a844e45b5c5e5a18ff12)) - @Your Name
- update CHANGELOG.md for v0.7.0 [skip ci] - ([10ea21a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/10ea21ab1a0f28ad463c3c74906ebcdc5ad251ec)) - @Your Name

### ⚡ Performance

- integrity lookups in one host-side loop; 10 hosts at once by default - ([9c9cb62](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9c9cb62c3b693ff7b008c141faad60e3a6a1416d)) - @medjedtxm

### 🧪 Testing

- posture P1 acceptance harness, plan §16.9 setup scenarios on controller platforms - ([d1bafa2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d1bafa2d90e99fd893f9ef5787fd22a8211d6529)) - @medjedtxm
- acceptance harness removes a platform container that failed to start - ([1ef5e07](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1ef5e072cb2d46c597506b43a620a605fdb5edeb)) - @medjedtxm
- pick the noisy caller's request, not whichever id sorts first - ([24ec57a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/24ec57a4ee8754e35c5e4a768b35c3227be27131)) - @medjedtxm
- playbook and MCP tool inventories name the BloodHound additions - ([d387911](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d387911c327d1fe81e16a95e195c9e6e1b56ad81)) - @medjedtxm
- the saved image archive is readable like the bundle's other files - ([bd5549f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/bd5549f90bd01e3a0fc4921a8f1253cbd3edc0ef)) - @medjedtxm
- documentation addresses in the segment overlap test (boundaries test) - ([7aadecf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7aadecf80d8f8b039659c921c0b0dce5072abb24)) - @medjedtxm
- worker-unit stubs take the unit name (per-tenant worker, 5fee209) - ([1ab2d0f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1ab2d0fd4690b146feb8a6f3b0610b4e6ca9d2d7)) - @medjedtxm
- mapping propagation sends nothing without a write index (bridge, 045d599) - ([efe8038](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/efe8038781e731b671659a0c7ad65015c72fe243)) - @medjedtxm
- triage tests use documentation addresses; the built-in playbook list names collect_triage.yml - ([69329ad](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/69329add7e203831eca7002cc17ec21329bcb719)) - @medjedtxm
- other suites follow the trivy-mcp lock entry and the upstream call signature - ([7545ec7](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7545ec71c98009abb36e378c0ccac93df0eba911)) - @medjedtxm
- the Windows install step's order and checks - ([6d4fcf8](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/6d4fcf82ed698e779edc27a540894fb047d59650)) - @medjedtxm
- direct tests for the 42 functions CI's policy named - ([b08c135](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b08c135ea472d8e4c019634d91066bf3785e0d49)) - @medjedtxm
- SshdConfig's spend and directive named by direct tests (CI policy) - ([e7e3833](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/e7e383392ada0e039f504e280cb82c80a7b1c33b)) - @medjedtxm
- the plugin's Syft id is not a secret [skip ci] - ([d3c1465](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d3c1465ddc49a1fb3880676d84262c6c14bf73b5)) - @medjedtxm
- the pfSense collector check tells a shell redirection from PHP's own closing tag [skip ci] - ([3103fb2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3103fb2e9914d926ee3b85cf5a58ee483692bf5c)) - @medjedtxm
- the pfSense fixture's forward target is a documentation address [skip ci] - ([9178802](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/9178802f32cbb2894005fdb6ca3e4f1acd6eb36e)) - @medjedtxm
- the Updater service key is a registry path, not a secret [skip ci] - ([ede6bc3](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ede6bc39926074f7f5b602c71d7612836a955a1c)) - @medjedtxm
- prove the SELinux label is set before the move, and a refused label fails cleanly [skip ci] - ([160654f](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/160654fb35dfc66c389340d1836f45b9013206e1)) - @Your Name

### ⚙️ Miscellaneous Tasks

- **(release)** v0.7.0 — posture + IR MCP, pre-commit enabled, scanners bumped [skip ci] - ([dbdbabf](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/dbdbabf463cf45611ce73adfb7eece6c59c9afbb)) - @Your Name
- posture static checks (ansible-lint, PSScriptAnalyzer, shellcheck); review fixes - ([b1d69a5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b1d69a56070caee4a9d51c8e7489ba911f28a92c)) - @medjedtxm
- test matrix as the coverage job runs it, with a timeout and hang stacks - ([66c6593](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/66c6593f07b48a3ebcfac45126aa30427feb2a1a)) - @medjedtxm
- the SharpHound CE download checksum is a pin, not a secret (secrets baseline) - ([d269f01](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d269f01489ba038c30ed97ad014f899a3b496133)) - @medjedtxm
- mark the SharpHound checksum audited (is_secret: false), as the other pins are - ([0384a5d](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/0384a5d368d425bd894c3c3ae60886f40a5d7974)) - @medjedtxm
- audited non-secrets of #28 in the secrets baseline - ([7d08d93](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/7d08d932849a921637b2e0a736eabf46199937a1)) - @medjedtxm
- secrets baseline line numbers follow the files (no entry added or removed) - ([4240d51](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4240d5182c30efefd798e085ea1be2471dd77cad)) - @medjedtxm
- audited test dummies in the secrets baseline, so the local hook passes - ([3ae15c2](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/3ae15c2eec9e829e68c11d12a1aed0fde5bced23)) - @medjedtxm
- a moved triage.py line in the secrets baseline (local hook) - ([97ac386](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/97ac386f86bb922df0e3f1288a51f102829fedce)) - @medjedtxm
- scripts/ci/local_ci.sh runs every CI job on this machine - ([4d07775](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/4d077751f55de3a2a61715dee9a9fae1ea9806a4)) - @medjedtxm
- the local type check and PSScriptAnalyzer really run - ([ce38e90](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ce38e90cbe3079ebd640ad3882e5ee2eb043a78c)) - @medjedtxm
- local_ci.sh fixes from its review - ([77b51db](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/77b51dbc569a2ffbb7ca10ca9b3266e60b5028ae)) - @medjedtxm
- one local CI matrix run at a time per checkout; secrets skip every venv [skip ci] - ([d12f436](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d12f4364259c054a77a2392d197dd1d9a564ffa9)) - @medjedtxm
- type, complexity, dead-code and playbook-shell checks for posture [skip ci] - ([8100825](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/8100825195890bd993aa8df057af57de12354081)) - @medjedtxm
- mark two secret-scanner false positives in the Windows autostart files [skip ci] - ([d717591](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/d71759186e09440bd52ed0128f418b16689e9ca1)) - @medjedtxm

### ◀️ Revert

- **(investigation-skill)** restore pre-PR-66 workflow with kill-chain tools as mandatory steps [skip ci] - ([b276088](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b276088b729f2b18a099ad567e7a4e7f5bc0e1b0)) - @Your Name

### Merge

- HTML report header overlap fix [skip ci] - ([1ebf064](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1ebf0649c8de29d57c542910de5f590cc5d8a268)) - @Thomas M
- architecture diagram in the README [skip ci] - ([cb0e5fb](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/cb0e5fb53a5424e20e1b4845f54c6af2d16e4b6f)) - @Thomas M
- setup.sh ends with what is left for the user [skip ci] - ([b714495](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/b7144954549618f2d8a13a7c495576f40f1ef7de)) - @Thomas M
- mcp-clients script for Codex and Continue [skip ci] - ([5550b80](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/5550b80c4224de317383c4f0a159ff05b1f4bb94)) - @Thomas M
- posture removes an extra user id 0 account (opt-in) [skip ci] - ([1dfd20a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/1dfd20a58aec6e677721687a12159e63f207e1d9)) - @Thomas M
- posture keeps a file's SELinux label when it edits or puts it back [skip ci] - ([c27fe3a](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/c27fe3a357c876add7fea6bd4eadbc958dde606f)) - @Thomas M

### Wip

- launchers read through (start-stop-daemon, su, runuser, systemd-run, doas) - ([ee0ecd5](https://github.com/thomasxm/CrowdSentinels-AI-MCP/commit/ee0ecd5485941484613ceca2950bdcbffb85d314)) - @medjedtxm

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
