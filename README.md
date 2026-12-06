<!-- mcp-name: io.github.thomasxm/crowdsentinel-mcp-server -->

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasxm/crowdsentinel-assets/main/logo.png" alt="CrowdSentinel Logo" width="400"/>

# CrowdSentinel MCP Server

### AI-Orchestrated Threat Hunting, Incident Response & Security Posture Remediation

[![PyPI](https://img.shields.io/pypi/v/crowdsentinel-mcp-server.svg)](https://pypi.org/project/crowdsentinel-mcp-server/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/crowdsentinel-mcp-server.svg)](https://pypi.org/project/crowdsentinel-mcp-server/)
[![Python](https://img.shields.io/pypi/pyversions/crowdsentinel-mcp-server?cacheSeconds=3600)](https://pypi.org/project/crowdsentinel-mcp-server/)
[![License](https://img.shields.io/badge/License-GPL%20v3-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-Compatible-purple.svg)](https://modelcontextprotocol.io/)
[![Tools](https://img.shields.io/badge/MCP%20Tools-228-brightgreen.svg)](https://github.com/thomasxm/CrowdSentinels-AI-MCP)
[![Rules](https://img.shields.io/badge/Detection%20Rules-6%2C000%2B-blue.svg)](https://github.com/thomasxm/CrowdSentinels-AI-MCP)

[![Install from PyPI](https://img.shields.io/badge/Install-pip%20install%20crowdsentinel--mcp--server-3775A9?style=for-the-badge&logo=pypi&logoColor=white)](https://pypi.org/project/crowdsentinel-mcp-server/)

[MCP Official Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.thomasxm/crowdsentinel-mcp-server) · [PyPI Package](https://pypi.org/project/crowdsentinel-mcp-server/)

**Open-source MCP orchestrator for AI-driven threat hunting and incident response across SIEM, event logs, packet captures and endpoints, plus human-approved remediation of host vulnerabilities and misconfigurations**

[Installation](#installation) · [Quick Start](#quick-start) · [What You Get](#what-you-get) · [Security Posture](#security-posture-optional) · [Configuration](#configuration) · [Architecture](#architecture) · [Documentation](#documentation)

</div>

> **Warning**
> This project is in active development and intended for **security testing, research, and educational purposes only**. It is not production-ready. Do not deploy in production environments. APIs, tool interfaces, and data formats may change without notice. Use at your own risk.

---

## Demo


https://github.com/user-attachments/assets/0d0381f0-5b68-43b2-8630-19ec130885b2



---

## What is CrowdSentinel?

SOC analysts lose time to the gaps between siloed tools: the SIEM, Windows event logs, packet captures and endpoint telemetry each have their own console and query language. **CrowdSentinel** is an open-source MCP server that puts them behind one interface, so an AI agent (Claude, Codex or any MCP client) can run a threat hunt or an incident-response investigation from a plain-English request. Detection rules, analytical frameworks and a persistent investigation state keep the agent on sound IR methodology rather than ad-hoc querying.

An optional second server, **CrowdSentinel Security Posture**, covers what comes after the hunt: it finds vulnerabilities, misconfigurations and Active Directory exposures on in-scope hosts and fixes them, with every fix approved by a person.

### Threat hunting and incident response

- **Natural Language Threat Hunting** - Hunt Elasticsearch in plain English; the agent picks and runs EQL sequences, ES|QL, Lucene queries and detection rules
- **6,000+ Detection Rules** - Lucene, EQL and ES|QL rules (Sigma-converted and Elastic) for Windows, Linux, macOS, cloud, network and identity, each mapped to MITRE ATT&CK
- **Framework-Driven Analysis** - Cyber Kill Chain stage hunting with pivots to adjacent stages, Pyramid of Pain IoC prioritisation, and Diamond Model adversary/infrastructure mapping
- **Multi-Source Analysis** - Elasticsearch/OpenSearch (SIEM), EVTX logs (Chainsaw + Sigma), PCAP files (Wireshark/TShark), live endpoint forensics (Velociraptor), local host forensics (osquery)
- **Cross-Tool IoC Correlation** - IoCs discovered in one source are automatically available to all the others
- **Persistent Investigation State** - IoC tracking, forensic timelines and cross-query correlation that survive across sessions (8GB FIFO storage)
- **AI-Guided Investigation Workflows** - Built-in prompts walk agents through IR methodology
- **Velociraptor Endpoint Forensics** - 25 tools for live artefact collection (processes, network, persistence, execution evidence, NTFS MFT, SRUM, remote EVTX) with automatic IoC extraction
- **Encoded-Command Deobfuscation** - Peels encoding layers off commands (PowerShell `-EncodedCommand`, base32/58/64/85, hex, char codes, URL/HTML encoding, ROT, XOR brute force, reversal, ciphers, compression: every decoding operation of [chepy](https://github.com/securisec/chepy), built in) so hidden C2 addresses surface as IoCs
- **Adaptive Schema Intelligence** - A data-driven schema registry (ECS, Sysmon, Windows Security, auditd, Zeek, Packetbeat, AWS CloudTrail) adapts hunts to each index's field conventions
- **DFIR Knowledge Resources** - 9 MCP resources exposing investigation playbooks, Pyramid of Pain reference and cross-correlation guidance
- **Standalone CLI** - Full threat hunting from the terminal without an MCP client

### Security posture (optional, separate MCP server)

- **Scope First** - No host is contacted until a person imports the rules of engagement; hosts outside the scope are refused and OT/ICS is always excluded
- **Find** - Missing security updates, weak configuration (Linux, FreeBSD, Windows) and Active Directory exposures, prioritised by KEV, EPSS and SSVC
- **Fix** - Each fix is planned as a check-mode run, applied only after a person approves the plan (an SSH-signed grant when an AI asks), then verified, with rollback available
- **IR Comes First** - Hosts under an incident-response hold are not touched without a person's acknowledgement
- **Export** - SARIF, OCSF, ECS, CSV, HTML, DefectDojo and more
- **CLI and MCP** - Every feature is available from `crowdsentinel posture` on the CLI and from its own MCP server

---

<a name="installation"></a>

---

<a name="installation"></a>
## Installation

```bash
pip install crowdsentinel-mcp-server      # or: uv pip install crowdsentinel-mcp-server
crowdsentinel setup                       # Chainsaw + Sigma rules; offers the optional tools
crowdsentinel doctor                      # checks the configuration (offline, no external calls)
```

From source, with the setup script (it installs the dependencies, asks about each optional tool, sets the
Elasticsearch connection and registers the MCP server with Claude Code; `--full` installs every extra):

```bash
git clone https://github.com/thomasxm/CrowdSentinels-AI-MCP.git
cd CrowdSentinels-AI-MCP && ./setup.sh
```

The 6,000+ detection rules ship inside the package. Optional extras: `[velociraptor]` (25 live endpoint
forensics tools) and `[posture]` (host scanning and patching, Python 3.11+). PCAP analysis needs `tshark`
(`sudo apt install tshark`). Sizes, `uvx`, OpenSearch and the full option list:
[docs/INSTALL.md](docs/INSTALL.md).

---

<a name="quick-start"></a>
## Quick Start

**1. Point CrowdSentinel at your SIEM**

```bash
export ELASTICSEARCH_HOSTS="https://localhost:9200"
export ELASTICSEARCH_API_KEY="your_api_key"      # or ELASTICSEARCH_USERNAME / ELASTICSEARCH_PASSWORD
```

**2. Add it to your AI client** (Claude Code shown; Claude Desktop, VS Code, Cursor, Codex and others:
[docs/MCP_CLIENTS.md](docs/MCP_CLIENTS.md))

```bash
claude mcp add crowdsentinel \
  -e ELASTICSEARCH_HOSTS="https://localhost:9200" \
  -e ELASTICSEARCH_API_KEY="your_api_key" \
  -- uvx crowdsentinel-mcp-server
```

**3. Ask in plain English**

```text
Do a quick threat hunt on our Windows and Linux hosts over the last 24 hours.
Were any of our hosts compromised in the last 24 hours? Investigate and give me the full picture.
Hunt for obfuscated or encoded commands on our hosts in the last 24 hours and tell me what they hide.
```

CrowdSentinel's workflow takes the agent through scoping, detection rules, hunting and analysis, endpoint
checks, the frameworks (MITRE ATT&CK, Cyber Kill Chain, Pyramid of Pain, Diamond Model), threat-intel
enrichment and a report.

**Or use the CLI** (every command: [docs/CLI.md](docs/CLI.md))

```bash
crowdsentinel hunt "powershell encoded" -i "winlogbeat-*"
crowdsentinel rules --platform windows --tactic credential_access
crowdsentinel detect windows_builtin_win_alert_mimikatz_keywords_lucene -i "winlogbeat-*"
crowdsentinel decode 'powershell -enc <base64>'
crowdsentinel pcap beaconing capture.pcap
crowdsentinel chainsaw hunt /path/to/evtx/
```

---

<a name="what-you-get"></a>
## What You Get

### Tool Categories (228 Tools: 149 in the IR server, 79 in the posture server)

| Category | Tools | Description |
|:---------|:-----:|:------------|
| **Elasticsearch Core** | 19 | Index, document, cluster, alias, data stream, raw API operations |
| **Threat Hunting** | 8 | Attack pattern detection, kill-chain stage hunting, timeframe hunts, anomaly detection |
| **EQL & ES\|QL Hunting** | 11 | Event-sequence queries, ES\|QL pipes, saved hunt history, capability detection |
| **Asset Discovery & Schema Intelligence** | 12 | Index discovery, data-driven schema detection (ECS, Sysmon, auditd, Zeek, CloudTrail…), smart search |
| **IoC Analysis & Deobfuscation** | 6 | IoC extraction, encoded-command decoding, kill-chain mapping, investigation reports |
| **Detection Rules** | 9 | 6,000+ rule library - list, execute, validate, suggest, batch execution |
| **Investigation Prompts** | 5 | Fast triage spine - 10 critical IR questions |
| **Chainsaw (EVTX)** | 5 | Sigma rule hunting, iterative IoC discovery |
| **Wireshark (PCAP)** | 11 | Network forensics, beaconing, lateral movement detection, traffic decoding |
| **Threat Intelligence** | 6 | IoC enrichment (Shodan, VirusTotal, AbuseIPDB, ThreatFox), API-key storage on request + MISP export/search |
| **Investigation State** | 10 | Persistent IoCs, cross-tool sharing, STIX 2.1 export, reporting |
| **Velociraptor (Endpoint)** | 26 | Live forensic artefact collection - processes, network, persistence, execution evidence, MFT, SRUM; `connect_velociraptor` links your (remote) Velociraptor server |
| **osquery (Local Host)** | 4 | SQL-based local host forensics - processes, sockets, users, ad-hoc queries |
| **Cross-Source Correlation** | 5 | SIEM ↔ endpoint pivots, IoC-driven endpoint hunts, unified timelines, time correlation |
| **Posture Handoff** | 8 | IR ↔ posture: hold hosts under investigation so posture changes nothing there, hand hosts to posture, import its report, read posture activity and findings |
| **Workflow Guidance & Status** | 4 | Next-step guidance, progressive disclosure, system status, storage cleanup |
| **Security Posture** (second MCP server, `crowdsentinel-posture-mcp-server`) | 79 | Scope, scans, findings, exceptions, IR holds and handoffs, AD / BloodHound, approvals, remediation, upstream scanners |

> **IR server:** 115 tools out of the box. The 25 Velociraptor tools and 3 SIEM-to-endpoint pivots register once a Velociraptor server is connected (`crowdsentinel velociraptor connect`, setup asks; [docs/VELOCIRAPTOR.md](docs/VELOCIRAPTOR.md)); the 4 osquery tools when a local `osqueryi` binary is present; 2 posture-handoff tools (`posture_context`, `posture_activity_check`) when `CROWDSENTINEL_POSTURE_BRIDGE=1`. The 10 high-risk write tools are hidden when `DISABLE_HIGH_RISK_OPERATIONS=true`.
>
> **Posture server** (`[posture]` extra): 64 tools always; the 12 `remediate_*` tools when remediation is enabled; 3 upstream scanner tools when an upstream MCP server is configured.

**Detection rules.** 6,000+ Lucene, EQL and ES|QL rules (Sigma-converted and Elastic) for Windows, Linux,
macOS, cloud, network and identity, each mapped to MITRE ATT&CK. A rule's fields are looked up in each
index's own mapping, so an ECS rule also runs on Winlogbeat, Sysmon or EVTX-ingested data
(`process.pe.original_file_name` → `winlog.event_data.OriginalFileName`); a rule whose fields the data
does not have is reported as not applicable instead of failing.

**Security frameworks.** MITRE ATT&CK (techniques from the event data), Cyber Kill Chain (7 stages, with
hunts of the adjacent stages), Pyramid of Pain (IoCs ranked by how hard they are to change) and the
Diamond Model (adversary, capability, infrastructure, victim).

**Threat intelligence.** Shodan InternetDB (no key needed), VirusTotal, AbuseIPDB and ThreatFox, plus
MISP export and search. When a lookup needs a key that is not set, the agent asks you for it and stores it
with `set_threat_intel_key`; from the CLI: `crowdsentinel ti set-key virustotal`. A key is checked with
one real lookup before it is kept, in a private file.

**Encoded-command deobfuscation.** Every decoding operation of [chepy](https://github.com/securisec/chepy)
is built in (base16-92, hex, char codes, URL/HTML encoding, ROT, XOR, ciphers, compression and more).
Hidden layers are peeled automatically during IoC extraction and by `decode_command`; a result counts
only when it reveals new evidence (a URL, an address, a domain or a command keyword). Keyed ciphers such
as a multi-byte XOR take an explicit recipe (`decode_command(recipe=...)`, `crowdsentinel decode --recipe`).

**Investigation state.** IoCs, timelines and findings persist across tools and sessions, shared between
data sources, with STIX 2.1 export.

---

<a name="security-posture-optional"></a>
## Security Posture (optional)

<div align="center">
<img src="https://raw.githubusercontent.com/thomasxm/crowdsentinel-assets/main/posture-logo.png" alt="CrowdSentinel Security Posture emblem" width="240"/>
</div>

A second MCP server and the `crowdsentinel posture` CLI: finds missing updates, weak configuration and
Active Directory exposures on hosts in an imported scope, and fixes them only after a person approves the
plan. Python 3.11 or newer.

```bash
pip install 'crowdsentinel-mcp-server[posture]'    # Python 3.11+; needs ssh and ssh-keygen
crowdsentinel posture setup                          # scanners, vulnerability data (~6 GB), a scan SSH key
cp ~/.crowdsentinel/posture/config/scope.yaml.example scope.yaml   # fill in what posture may touch
crowdsentinel posture scope import scope.yaml
crowdsentinel posture check-access group:linux       # after the inventory below
crowdsentinel posture scan group:linux --layer os_packages --layer config
crowdsentinel posture findings list -o table
crowdsentinel posture export -f sarif > findings.sarif
```

The inventory is an Ansible inventory named in `~/.crowdsentinel/posture/config/posture.yaml`
(`inventory: {sources: [/path/to/inventory.yml]}`). Each host names its scan account and the key setup
made: `ansible_user: scanner`, `ansible_ssh_private_key_file: ~/.crowdsentinel/posture/ssh/id_ed25519_scan-linux`.
Put that key's `.pub` in the account's `authorized_keys` on the host, and the host's key in
`~/.crowdsentinel/posture/ssh/known_hosts`. `crowdsentinel posture quickstart` asks these questions and
writes the files for you.

**Fix what it found: plan, a person approves, apply, verify.** A plain `posture setup` leaves patching off
(the default, report-only). Turn it on with `remediation_enabled: true` in the setup answers
(`crowdsentinel posture quickstart` asks; then `crowdsentinel posture setup --answers setup.answers.yaml`,
which also makes the patch key), and name in `posture.yaml` who may approve and how many hosts may fail:
`remediation: {enabled: true, max_fail_percentage: 0, approver_keys: [{identity: you@corp.example, key: "<your SSH public key>"}]}`.
Give each host its patch account in the inventory: `posture_patch_user: patcher`,
`posture_patch_private_key_file: ~/.crowdsentinel/posture/ssh/id_ed25519_patch-linux` (that account needs
`sudo` without a password; Debian and Ubuntu hosts also need `python3-apt`, which the dry run uses).

```bash
crowdsentinel posture remediate plan group:linux               # check mode: what would change, nothing runs (--kev: KEV only)
crowdsentinel posture remediate show <plan-id>                 # each host's package versions (or script), and the plan's sha256
crowdsentinel posture remediate approve <plan-id> --sha256 <sha256> --key ~/.ssh/approver_ed25519_sk
crowdsentinel posture remediate apply <plan-id>
crowdsentinel posture remediate verify <plan-id>               # rescans what the plan changed
crowdsentinel posture remediate rollback <plan-id>             # if needed: an undo plan, approved again
```

Everything else, including the posture MCP server, where an AI client asks and a person approves, and IR
holds: [docs/POSTURE.md](docs/POSTURE.md).

---

<a name="configuration"></a>
## Configuration

| Variable | Purpose |
|:---------|:--------|
| `ELASTICSEARCH_HOSTS` or `ELASTICSEARCH_CLOUD_ID` | Where the SIEM is |
| `ELASTICSEARCH_API_KEY`, or `ELASTICSEARCH_USERNAME` + `ELASTICSEARCH_PASSWORD` | How to sign in |
| `VERIFY_CERTS`, `ELASTICSEARCH_CA_CERT` | TLS verification (keep it on outside a lab) |
| `DISABLE_HIGH_RISK_OPERATIONS=true` | Hide the write tools |
| `VELOCIRAPTOR_API_CONFIG` | Enable the 25 Velociraptor tools |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `THREATFOX_API_KEY` | Threat-intel keys (or let the agent ask) |

Transports: stdio (default), `--transport streamable-http` and `--transport sse` with `--host`, `--port`
and `--path`. All variables, mTLS, MISP and production examples: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

**Compatibility:** Python 3.10+ (posture 3.11+); Elasticsearch 8.x; OpenSearch through
`crowdsentinel-opensearch-mcp-server`; any MCP client.

---

## Architecture

CrowdSentinel (threat hunting and incident response) and Posture (scan and patch) are two platforms, each with its own MCP server. They work together through Elasticsearch and three main links: a handoff of hosts to check, an IR hold on hosts under investigation, and an activity index so hunts don't mistake Posture's scans for an attacker.

<p align="center">
  <a href="https://raw.githubusercontent.com/thomasxm/crowdsentinel-assets/main/crowdsentinel-architecture.png"><img src="https://raw.githubusercontent.com/thomasxm/crowdsentinel-assets/main/crowdsentinel-architecture.png" alt="CrowdSentinel + Posture architecture: the CrowdSentinel MCP server reads Elasticsearch/OpenSearch and its data providers (Velociraptor, osquery, Chainsaw, Wireshark, threat intel); Posture runs scope guard, collectors, scanners, findings and remediation approved by a person against the host fleet; they meet in Elasticsearch and through three main links: handoff, IR hold and activity index" width="900"/></a>
</p>

<details>
<summary>Text version: the two MCP servers, how they meet, their data sources and targets, and the roadmap backends</summary>

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│               LLM client: Claude Code, Claude Desktop, any MCP client              │
└────────────────────┬───────────────────────────────────────────┬───────────────────┘
                     │ MCP: stdio / SSE / HTTP                   │ MCP: stdio / HTTP
                     │ HTTP: Origin check, audit log             │
                     ▼                                           ▼
┌────────────────────────────────────────┐  ┌────────────────────────────────────────┐
│ CrowdSentinel MCP server (IR)          │  │ Posture MCP server (scan and patch)    │
│ up to 149 tools                        │  │ up to 79 tools                         │
│                                        │  │                                        │
│ - Hunting: Lucene, EQL, ES|QL          │  │ - Scope guard: imported scope,         │
│ - 6,000+ detection rules, test-run     │  │   IR holds, OT/ICS always excluded     │
│   on the data before they are offered  │  │ - Collectors: SSH (Ansible), PowerShell│
│ - Endpoint: Velociraptor, osquery      │  │   remoting (PSRP), Active Directory    │
│ - Offline: Chainsaw (EVTX), Wireshark  │  │ - Scanners: Grype, Trivy, Syft,        │
│ - Deobfuscation and IoC extraction     │  │   OSV-Scanner, Nuclei, OpenSCAP        │
│ - Threat-intel enrichment              │  │ - Findings: KEV, EPSS, SSVC, due dates │
│ - Frameworks: MITRE ATT&CK, Kill       │  │ - Remediation: plan, a person approves,│
│   Chain, Pyramid of Pain, Diamond      │  │   apply, verify, roll back             │
│ - Investigation state, STIX 2.1        │  │                                        │
└────────────────────┬───────────────────┘  └────────────────────┬───────────────────┘
                     │                                           │
                     │ ◄── handoff · IR hold · activity index ──►│
                     ▼                                           ▼
┌────────────────────────────────────────┐  ┌────────────────────────────────────────┐
│ Elasticsearch / OpenSearch (SIEM)      │  │ Hosts in scope: Linux, FreeBSD,        │
│ Velociraptor server (remote) and its   │  │   Windows Server, Active Directory     │
│   endpoint clients                     │  │ Vulnerability data: Grype and Trivy    │
│ Local: osquery, Chainsaw, TShark       │  │   databases, CISA KEV, FIRST EPSS      │
│ Threat intel: Shodan InternetDB,       │  │ Elasticsearch: findings and activity   │
│   VirusTotal, AbuseIPDB, ThreatFox,    │  │   indices (read by the IR server)      │
│   MISP                                 │  │                                        │
└────────────────────┬───────────────────┘  └────────────────────────────────────────┘
                     │
                     ▼ roadmap
┌────────────────────────────────────────────────────────────────────────────────────┐
│                   Splunk (SIEM) · Wazuh (EDR/XDR) · Zeek (NSM/IDS)                 │
└────────────────────────────────────────────────────────────────────────────────────┘
```

</details>

---


<a name="documentation"></a>
## Documentation

You can ask your LLM model to read and parse the documents.

| Guide | What it covers |
|:------|:---------------|
| [docs/INSTALL.md](docs/INSTALL.md) | Every install path, installed sizes, OpenSearch |
| [docs/MCP_CLIENTS.md](docs/MCP_CLIENTS.md) | Configuration for each MCP client and transport |
| [docs/CLI.md](docs/CLI.md) | Every CLI command, output formats, agent mode, pipelines |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | All environment variables, production examples, write protection |
| [docs/EXAMPLES.md](docs/EXAMPLES.md) | Worked investigations |
| [docs/POSTURE.md](docs/POSTURE.md) | Security posture: scope, scanning, approvals, remediation |
| [docs/VELOCIRAPTOR.md](docs/VELOCIRAPTOR.md) | Live endpoint forensics |
| [THREAT_HUNTING_GUIDE.md](THREAT_HUNTING_GUIDE.md) | Threat hunting workflows |
| [DETECTION_RULES_GUIDE.md](DETECTION_RULES_GUIDE.md) | The detection rules |
| [CYBER_KILL_CHAIN_GUIDE.md](CYBER_KILL_CHAIN_GUIDE.md) | Kill chain analysis |
| [CHAINSAW_GUIDE.md](CHAINSAW_GUIDE.md) | EVTX analysis with Sigma |
| [INVESTIGATION_PROMPTS_GUIDE.md](INVESTIGATION_PROMPTS_GUIDE.md) | Fast triage questions |
| [AI_AGENT_INTEGRATION.md](AI_AGENT_INTEGRATION.md) | Workflow guidance for AI agents |
| [TRANSPORT_MODES.md](TRANSPORT_MODES.md) | stdio, SSE and HTTP in depth |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Detailed architecture |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Developing and testing CrowdSentinel |
| [docs/ROADMAP.md](docs/ROADMAP.md) | What is planned |

---

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

## Licence

GNU General Public Licence v3.0 - See [LICENSE](LICENSE) for details.

---


---

## Acknowledgements

CrowdSentinel stands on the shoulders of outstanding open-source projects. Thank you to all of their maintainers and contributors.

**Protocol & server framework**

- [Model Context Protocol](https://modelcontextprotocol.io/) - the protocol connecting LLMs to tools, by Anthropic
- [FastMCP](https://github.com/jlowin/fastmcp) - the Python MCP server framework this project is built on

**Analysis engines & forensic tools**

- [Chainsaw](https://github.com/WithSecureLabs/chainsaw) - EVTX log analyser by WithSecure Labs
- [Velociraptor](https://docs.velociraptor.app/) - live endpoint forensics and DFIR platform by Velocidex/Rapid7
- [osquery](https://osquery.io/) - SQL-powered host instrumentation by the osquery Foundation
- [Wireshark / TShark](https://www.wireshark.org/) - network protocol analysis by the Wireshark Foundation
- [Chepy](https://github.com/securisec/chepy) - CyberChef-like decoding library; CrowdSentinel's decoders are adapted from chepy 7.6.0 (GPL-3.0)
- [sqlglot](https://github.com/tobymao/sqlglot) - SQL parser used to safely validate osquery queries

**Detection content**

- [Sigma / SigmaHQ](https://github.com/SigmaHQ/sigma) - the community detection rule standard and rule corpus
- [Elastic detection-rules](https://github.com/elastic/detection-rules) - Elastic's prebuilt EQL/ES|QL detection rules
- Community-contributed Sigma and custom rules

**Security posture**

- [Grype](https://github.com/anchore/grype) and [Syft](https://github.com/anchore/syft) - vulnerability scanning and software inventory (SBOM) by Anchore
- [Trivy](https://github.com/aquasecurity/trivy) - vulnerability and misconfiguration scanner by Aqua Security
- [OSV-Scanner](https://github.com/google/osv-scanner) - dependency scanning against the OSV database by Google
- [Nuclei](https://github.com/projectdiscovery/nuclei) - template-based checks by ProjectDiscovery
- [OpenSCAP](https://www.open-scap.org/) and the [SCAP Security Guide](https://github.com/ComplianceAsCode/content) - configuration and CIS benchmark checks
- [Ansible](https://github.com/ansible/ansible) - how posture reaches hosts and applies approved fixes
- [BloodHound](https://github.com/SpecterOps/BloodHound) - Active Directory attack paths by SpecterOps
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss/) - which vulnerabilities are exploited, and how likely they are to be

**Data platforms & threat intelligence**

- [Elasticsearch](https://github.com/elastic/elasticsearch-py) and [OpenSearch](https://github.com/opensearch-project/opensearch-py) Python clients
- [MISP / PyMISP](https://github.com/MISP/PyMISP) - open-source threat intelligence platform and client
- [stix2](https://github.com/oasis-open/cti-python-stix2) - OASIS STIX 2.1 library for structured IoC export
- [Shodan InternetDB](https://internetdb.shodan.io/), [VirusTotal](https://www.virustotal.com/), [AbuseIPDB](https://www.abuseipdb.com/), and [abuse.ch ThreatFox](https://threatfox.abuse.ch/) - IoC enrichment services with free tiers

**Development & testing**

- [testcontainers-python](https://github.com/testcontainers/testcontainers-python) - real Elasticsearch containers for the live test tiers
- [pytest](https://pytest.org/), [Ruff](https://github.com/astral-sh/ruff), [Bandit](https://github.com/PyCQA/bandit) - test runner, linting, and SAST

**Methodology frameworks**

- Cyber Kill Chain (Lockheed Martin), Pyramid of Pain (David J. Bianco), Diamond Model (Caltagirone, Pendergast & Betz), [MITRE ATT&CK](https://attack.mitre.org/)

---

<div align="center">

**Made for the security community by [medjedtxm](https://github.com/thomasxm)**

[![GitHub](https://img.shields.io/badge/GitHub-CrowdSentinel-181717?style=for-the-badge&logo=github)](https://github.com/thomasxm/CrowdSentinels-AI-MCP)
[![PyPI](https://img.shields.io/badge/PyPI-crowdsentinel--mcp--server-3775A9?style=for-the-badge&logo=pypi&logoColor=white)](https://pypi.org/project/crowdsentinel-mcp-server/)

</div>
