# Installing CrowdSentinel

_Moved from the README; see [README.md](../README.md) for the overview._

### Install from PyPI (recommended)

```bash
# Install with pip
pip install crowdsentinel-mcp-server

# Or install with uv
uv pip install crowdsentinel-mcp-server

# Download detection rules, Chainsaw, and Sigma rules (one-time)
crowdsentinel setup

# Validate connector configuration and readiness (offline, no external calls)
crowdsentinel doctor
```

This installs the threat-hunting and incident-response server. `crowdsentinel setup` then lists the
**optional tools** (Velociraptor, security posture) and, at a terminal, asks whether
to install each one (default no); for posture it also offers its one-time setup. `crowdsentinel doctor`
lists them too, each with the command that adds it. See also
[Posture (optional subsystem)](#posture-optional-subsystem) below.

**Optional extras:**

```bash
# Velociraptor live endpoint forensics (adds 25 MCP tools)
pip install 'crowdsentinel-mcp-server[velociraptor]'

# Posture scanner + remediation (adds `crowdsentinel posture` CLI and the
# `crowdsentinel-posture-mcp-server` MCP server; needs Python 3.11 or newer).
# Then set it up with `crowdsentinel posture quickstart`. See docs/POSTURE.md.
pip install 'crowdsentinel-mcp-server[posture]'
```

Detection rules (6,000+ Lucene + EQL + ES|QL) are **bundled with the package** - no download needed. The `setup` command downloads additional tools:
- Chainsaw binary for EVTX analysis
- 3,000+ Sigma rules for Chainsaw

Downloaded tools are stored in `~/.crowdsentinel/` and persist across package upgrades.

**System dependency for PCAP analysis:**

```bash
# Required for network traffic analysis and cross-tool IoC correlation
sudo apt install tshark    # Debian/Ubuntu/Kali
sudo dnf install wireshark-cli  # Fedora/RHEL
brew install wireshark     # macOS
```

### Run directly with uvx (no install needed)

```bash
# Elasticsearch
uvx crowdsentinel-mcp-server

# OpenSearch
uvx --from crowdsentinel-mcp-server crowdsentinel-opensearch-mcp-server
```

### Install from source

```bash
git clone https://github.com/thomasxm/CrowdSentinels-AI-MCP.git
cd CrowdSentinels-AI-MCP
chmod +x setup.sh && ./setup.sh

# Or install everything, including all optional extras (velociraptor, posture)
./setup.sh --full
```

The setup script will:
- Ask which optional tools to install (Velociraptor, security posture); default no
- Install dependencies (pipx, uv, Claude Code CLI if needed)
- Bundle 6,000+ detection rules and download Chainsaw binary
- Prompt for Elasticsearch credentials (never hardcoded)
- Configure the MCP server with Claude Code
- Validate your connection

With `--full`, every optional extra is installed too, so every MCP tool has its dependencies available - the recommended mode for a production-ready server. That includes posture's packages (not its Kerberos extra), but not posture's setup: add `--with posture` for that.

Out of the box the server registers 115 tools. The 25 Velociraptor tools and 3 SIEM-to-endpoint pivot tools register once a Velociraptor server is connected (setup asks for its API client config; or `crowdsentinel velociraptor connect FILE`; [VELOCIRAPTOR.md](VELOCIRAPTOR.md)), the 4 osquery tools when an `osqueryi` binary is installed, and 2 posture-handoff tools when `CROWDSENTINEL_POSTURE_BRIDGE=1`: 149 in all. The posture server (`[posture]` extra) is a second MCP server with up to 79 more: 64 always, 12 remediation tools when remediation is enabled, 3 upstream scanner tools when an upstream MCP server is configured. Both servers together: 228.

### Posture (optional subsystem)

The posture subsystem (scope-gated host scanning + approver-gated remediation) ships as an optional extra. It brings a new CLI (`crowdsentinel posture`) and a second MCP server (`crowdsentinel-posture-mcp-server`).

It needs **Python 3.11 or newer**: on 3.10 the extra installs without its scanning dependencies
(Ansible, pypsrp), and posture cannot run.

```bash
# Add the posture extra on top of the main package
pip install 'crowdsentinel-mcp-server[posture]'
# or with uv
uv pip install 'crowdsentinel-mcp-server[posture]'

# Set posture up (one-time): a few questions write the scope (what posture may touch) and the setup
# answers, then it imports the scope and sets up this controller
crowdsentinel posture quickstart

# Check the posture setup: each item ok, warn or fail, with what to do
crowdsentinel posture doctor -o summary

# Or from the source tree with the shared setup script (threat hunting, then posture)
./setup.sh --with posture
```

Read [docs/POSTURE.md](POSTURE.md) for the approval boundary (user vs system mode). CLI examples and the full subsystem overview are in [docs/POSTURE.md](POSTURE.md).

### Installed Size

Measured for 0.7.2 on 2026-12-06: `pip install` from PyPI into a fresh `python:3.12-slim` container, then
`crowdsentinel posture setup` in user mode. Plan the disk accordingly: posture's vulnerability data is by
far the largest part.

**Core package (`pip install crowdsentinel-mcp-server`, or `uvx`):**

| Component | Size | Notes |
|---|---|---|
| **CrowdSentinel package** | **60 MB** | The server, the CLI and the posture code |
| - Bundled Sigma rules (`src/rules/`) | 30 MB | 6,000+ pre-converted detection rules |
| - Elastic TOML rules (`src/detection-rules/`) | 17 MB | Original TOML rules + hunting queries |
| - Posture code (`src/posture/`) | 9 MB | Runs only with the `[posture]` extra |
| - Other Python code (clients, tools, ...) | 4 MB | |
| **Dependencies** | **118 MB** | 65 packages |
| - `cryptography` | 16 MB | TLS |
| - `pygments` | 10 MB | Syntax highlighting |
| - `sqlglot` | 9 MB | ES\|QL / SQL parsing |
| - `elasticsearch` | 9 MB | ES Python client |
| - `pymisp` | 6 MB | MISP export and search |
| - `pydantic_core`, `opensearchpy` | 5 MB each | Validation engine, OpenSearch client |
| **Core total** | **178 MB** | |

**Optional extras (`pip install 'crowdsentinel-mcp-server[EXTRA]'`):**

| Extra | Adds | Largest parts | What it enables |
|---|---|---|---|
| `[velociraptor]` | +33 MB | `grpc` (27 MB) | 25 Velociraptor tools + 3 SIEM-to-endpoint pivot tools, once `VELOCIRAPTOR_API_CONFIG` names an API client config ([VELOCIRAPTOR.md](VELOCIRAPTOR.md)) |
| `[posture]` | +30 MB | `ansible-core` (21 MB) | `crowdsentinel posture` and the `crowdsentinel-posture-mcp-server` MCP server (64 tools; 76 with remediation enabled, 79 with upstream scanners); Python 3.11+ |
| `[velociraptor,posture]` | +60 MB | | Both: **238 MB** in all, 84 packages |

**Posture setup (`crowdsentinel posture setup`), stored in `~/.crowdsentinel/posture/`:**

| Component | Installed | Notes |
|---|---|---|
| Vulnerability databases | 5.4 GB | Grype 3.6 GB, Trivy 1.8 GB; refreshed by `crowdsentinel posture data refresh` |
| Pinned scanners | 0.7 GB | trivy, trivy-mcp, nuclei, grype, syft, osv-scanner, checksec |
| Prioritisation feeds | 47 MB | CISA KEV, EPSS, vulnrichment, end-of-life |
| Ansible collection `ansible.windows` | 8 MB | For Windows targets |
| **Posture setup total** | **6.2 GB** | First run took 3 min 22 s; needs `ssh` and `ssh-keygen` (openssh-client) on the controller |

**Additional tools (via `crowdsentinel setup`):**

| Component | Download | Installed | Notes |
|---|---|---|---|
| Chainsaw binary (v2.13.1) | ~3 MB | ~15 MB | EVTX log analysis engine |
| Sigma rules (SigmaHQ) | ~3 MB | ~30 MB | 3,000+ Sigma rules for Chainsaw |
| Chainsaw mappings | - | <1 MB | Event log source mappings |
| **Setup total** | **~6 MB** | **~46 MB** | Stored in `~/.crowdsentinel/` |

**System packages (via the package manager):**

| Component | Installed | Install Command | Notes |
|---|---|---|---|
| tshark + Wireshark libs | ~132 MB | `sudo apt install tshark` | PCAP network analysis - required for cross-tool IoC correlation |
| osquery (`osqueryi`) | - | [osquery.io/downloads](https://osquery.io/downloads) | Enables the 4 osquery tools |

**Full installation summary:**

| Scenario | Total Disk Space |
|---|---|
| Core only (`pip install`) | ~178 MB |
| Core + Chainsaw setup (`crowdsentinel setup`) | ~224 MB |
| Core + both extras | ~238 MB |
| Core + both extras + posture setup | **~6.5 GB** |
| Add tshark | +132 MB |

The PyPI download is a **10.3 MiB** wheel: the bundled detection rules compress well.

---

<a name="quick-start"></a>
