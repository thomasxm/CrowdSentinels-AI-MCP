# CrowdSentinel Range — Companion Telemetry-Generation Project

| | |
|---|---|
| **Status** | Draft / awaiting Phase 0 kickoff |
| **Date** | 2026-05-31 |
| **Owner** | medjed |
| **Working repo name** | `crowdsentinel-range` (separate sibling repo) |
| **Relates to** | CrowdSentinel MCP Server (this repo) — the *consumer* of the telemetry this project produces |

---

## 1. Motivation — the gap this closes

CrowdSentinel is a mature **consumption / analysis** layer for DFIR:

- **Data sources it reads:** Elasticsearch / OpenSearch (SIEM), Velociraptor (live endpoint forensics), EVTX via Chainsaw + Sigma, PCAP via tshark/Wireshark.
- **Intel:** Shodan, VirusTotal, AbuseIPDB, ThreatFox.
- **Brains:** 6,060 detection rules (Lucene / EQL / ES|QL), MITRE ATT&CK mapping, 4 frameworks (Kill Chain, Pyramid of Pain, Diamond, ATT&CK), persistent investigation state + IoC correlation, 125+ MCP tools.
- **Interfaces:** MCP server + standalone CLI.

**The missing capability:** CrowdSentinel can *reason about* telemetry, but it cannot *produce realistic telemetry on demand*. Every demo, tutorial, and DFIR walkthrough currently depends on already having a populated ES, real EVTX, real PCAPs, and live endpoints. That makes demos brittle and non-reproducible.

**This project** builds a reproducible AWS range that **generates ground-truth-labeled telemetry into exactly CrowdSentinel's data sources** (Elasticsearch first; EVTX / PCAP / Velociraptor later). It turns CrowdSentinel from "bring your own data" into a self-contained, reproducible demo and training platform.

---

## 2. Research summary — why AWS + custom Terraform + vendored attack engine

Surveyed the Terraform cyber-range landscape (2025/2026). Key finding: **no existing project ships the full target** (Terraform + edge devices + multi-domain + ES/Velociraptor-native instrumentation), and **edge devices (pfSense/VyOS) are a hypervisor concern, not a cloud one** — they are natural on Proxmox/libvirt and awkward-to-impossible in AWS/Azure.

| Project | Platform / stack | Relevance |
|---|---|---|
| **AutomatedEmulation** (iknowjason) | AWS; Terraform; **+ MCP server**; Caldera + LLM ability-building; ART + PurpleSharp + Sysmon + VECTR | **Chosen spiritual base.** Closest to CrowdSentinel's AI/MCP angle. Tiny (1 Linux + 1 Win), no AD/ES/Velociraptor/edge — we add the instrumentation it lacks. |
| **Splunk Attack Range v5** | AWS/Azure/GCP/local; Splunk | Most mature attack engine (ART/Caldera/PurpleSharp/BadBlood/CapAttack). Splunk-centric (wrong sink). Borrow the emulation orchestration ideas. |
| **Adaz** (christophetd) | Azure; **Elasticsearch + Kibana**; Sysmon + WEF | ES-native (right sink, wrong platform). Borrow the Beats→ES + Sysmon + audit-policy approach. Old (2020–21). |
| **GOAD** (Orange-Cyberdefense) | Proxmox/Azure/VMware/VirtualBox; Terraform/Vagrant/Ansible | Best multi-forest/multi-domain vulnerable AD content. Offense-only (not instrumented). Reserve for future Proxmox expansion. |
| **Ludus** (Bad Sector Labs) | Proxmox; YAML + Packer + Ansible; **VyOS router + VLAN segmentation** | Right platform + edge for the *future* expansion. Not Terraform. |
| **DetectionLab** (clong) | VMware/AWS/Azure; Splunk + Velociraptor + Fleet | Unmaintained since 2023-01-01. Reference for defender logging best practices only. |

**Decision rationale:** Start on AWS with the AutomatedEmulation pattern (1 Linux + 1 Windows, pure Terraform), but add the CrowdSentinel-native instrumentation it lacks. Vendor the proven attack engine (ART/Caldera/PurpleSharp/BadBlood) rather than rebuilding it. Defer pfSense/VyOS/multi-domain to a later Proxmox-based expansion (Section 11).

---

## 3. Locked decisions (2026-05-31)

| Dimension | Decision |
|---|---|
| Cloud | AWS, single region |
| Hosts (v1) | 1× Ubuntu 22.04 EC2 (also hosts the SIEM) + 1× Windows Server 2022 EC2 |
| IaC | Pure **Terraform** (`hashicorp/aws`); in-guest config via **SSM Run Command + S3 artifact bundle** (no inbound RDP/SSH to the world) |
| Attack engine | **Vendored**: Atomic Red Team (Invoke-Atomic), Caldera, PurpleSharp, BadBlood-style AD seeding (local users for v1, no domain yet) |
| Telemetry sinks | **Elasticsearch** first (`winlogbeat-*` / `filebeat-*` / `auditbeat-*`); EVTX export, PCAP, Velociraptor in later phases |
| Scope | **Minimal vertical slice first** — prove deploy → attack → telemetry → CrowdSentinel detects, then expand |
| Dropped for v1 | pfSense / VyOS / FreeBSD edge, multi-domain AD (future Proxmox expansion) |

**Alignment win (conditional — see review C1/C2 in §13):** Beats default to ECS indices `winlogbeat-*` / `filebeat-*` / `auditbeat-*` — exactly what CrowdSentinel's existing example commands hunt (e.g. `crowdsentinel hunt "event.code:4625" -i winlogbeat-*`). The range's output is drop-in compatible with CrowdSentinel's 6,060 rules **only if** the Beats **modules** (`powershell`, `sysmon`, `security` for Winlogbeat; `auditd` for Auditbeat) are enabled **and** `winlogbeat setup --index-management --pipelines` is run once against the self-managed ES (no Kibana Fleet is present to do this for us). Raw channel forwarding alone does **not** populate the ECS fields (`powershell.file.script_block_text`, `event.category`, `host.os.type`) that the rules require. This is the single most dangerous assumption in the plan — treat module + pipeline setup as mandatory, not optional.

---

## 4. Architecture

```
                         ┌──────────────────────────────────────────┐
   Operator machine ─────┤ AWS VPC (10.50.0.0/16)                    │
   (CrowdSentinel CLI/MCP)│                                           │
        │  SG locked to   │  ┌────────────────────────────────────┐  │
        │  operator /32   │  │ Linux EC2 (t3.large)  10.50.1.10    │  │
        └──ES:9200 (TLS)──┼─▶│  • Elasticsearch + Kibana (docker)  │  │
                          │  │  • Sysmon-for-Linux + auditd        │  │
                          │  │  • Filebeat + Auditbeat ──┐ to ES   │  │
                          │  │  • Caldera server          │        │  │
                          │  │  • (Phase 6) Velociraptor  │        │  │
                          │  └────────────────────────────┼────────┘  │
                          │                               │           │
                          │  ┌────────────────────────────▼────────┐  │
                          │  │ Windows EC2 (t3.medium) 10.50.1.20   │  │
                          │  │  • Sysmon (+SwiftOnSecurity cfg)     │  │
                          │  │  • Winlogbeat ───────────────▶ ES    │  │
                          │  │  • PS ScriptBlock+Module logging     │  │
                          │  │  • Advanced audit policy             │  │
                          │  │  • Invoke-Atomic, PurpleSharp,       │  │
                          │  │    Caldera Sandcat agent             │  │
                          │  └──────────────────────────────────────┘  │
                          └────────────────────────────────────────────┘
```

- **CrowdSentinel** runs on the operator's machine, pointed at the range's ES public endpoint, which is SG-locked to the operator's auto-detected public IP (the AutomatedEmulation pattern: detect via an IP-echo service at apply time, default `var.operator_cidr` to `<ip>/32`).
- **ES placement (default):** Elasticsearch in Docker on the Linux EC2. ⚠️ **Do NOT reuse this repo's `docker-compose-elasticsearch.yml` as-is** — it is a 3-node cluster + Kibana (~4 GB committed) and will OOM a t3.large alongside Caldera + Beats (review C3). Ship a **dedicated single-node** compose (`discovery.type=single-node`, one node, heap pinned `ES_JAVA_OPTS=-Xms2g -Xmx2g`), **Kibana omitted** (CrowdSentinel does not need it), `xpack.security.enabled: true` + TLS. Self-contained, no managed-service account. Alternative (Elastic Cloud) deferred.
- **Beats vs Elastic Agent:** start with **Beats** (Winlogbeat/Filebeat/Auditbeat) — simpler against a self-managed ES with no Kibana Fleet, and produces the `winlogbeat-*` indices CrowdSentinel expects. Elastic Agent + Fleet is a later upgrade.
- **Secrets:** ES credentials / API keys live in **SSM Parameter Store (SecureString)**, injected at provision time — never hardcoded, never in Terraform state. `.tfvars` and local state gitignored; remote state (S3 + DynamoDB, encrypted) for gated integration runs.

### 4.1 Security model — intentionally-vulnerable hosts, locked-down network

Two postures, deliberately separated. **Do not conflate them.**

**(A) Host posture: intentionally weak — by design.**
The Linux and Windows victim hosts are *meant to be exploitable* so that the simulated attack scripts (ART, Caldera, PurpleSharp, scenario payloads) actually succeed and produce realistic telemetry. Expect, and intentionally allow: relaxed/disabled Defender real-time protection, weak local credentials, intentionally vulnerable services, and pre-installed offensive tooling. **Host-level "insecurity" findings are expected, not defects.** IaC/host scanners will have these specific findings baselined/suppressed with a documented justification — we do **not** harden the victims.

**(B) Network / infrastructure posture: strict — operator-only.**
The infrastructure must never be reachable from the public internet. Only the operator machine may reach the range, to launch simulations and review logs.

- **No public ingress except the operator `/32`.** Every SG ingress CIDR == `var.operator_cidr` (operator public IP). Zero `0.0.0.0/0` ingress.
  - **Fail-closed (review C-1):** `var.operator_cidr` is declared **with no default** and a `validation` block that rejects empty strings, `0.0.0.0/0`, and `::/0`. IP detection runs in the **Taskfile `task up` pre-apply step** (`curl -sf https://checkip.amazonaws.com`); if the curl fails, `task up` **aborts before `terraform apply`** — never relying on a Terraform `data "http"` to populate a security-critical variable. The Tier-2 suite includes a **negative test**: `plan` with `operator_cidr = ""` or `"0.0.0.0/0"` must fail.
- **Prefer no public IPs at all — and that requires VPC endpoints (review C-2).** Default to **private subnets + AWS SSM Session Manager** (no inbound ports). For SSM to work in a truly private subnet, the `network` module **must** provision interface VPC endpoints for `ssm`, `ssmmessages`, `ec2messages` + a gateway endpoint for `s3` (artifact-bundle pulls). With these, no NAT/public IP is needed for AWS API traffic. A public IP on the SIEM host (ES:9200/TLS) is *optional* and, if used, SG-locked to the operator `/32`.
- **Egress containment — concrete mechanism (review C-3).** "NAT allowlist" is not an AWS primitive. Enforce egress **default-deny at both SG and NACL layers**: each instance SG **omits** the Terraform-default catch-all `egress 0.0.0.0/0` and lists only explicit allowed destination CIDRs/ports (VPC CIDR for ES/Caldera; scenario-required mirror prefixes as TF variables). Prefer **zero internet egress** via VPC endpoints; only add a NAT with an explicit destination allowlist if a scenario genuinely needs external downloads. Tier-2 asserts no SG egress rule is `0.0.0.0/0` protocol `-1`.
- **Isolated, dedicated account/VPC (REQUIRED, not "recommended" — review M-3).** No peering, no transit to other VPCs/accounts. The Taskfile pre-apply step validates the current account ID against `CROWDSENTINEL_RANGE_ACCOUNT_ID` and aborts on mismatch. **NACLs (review M-5)** mirror the SG logic at the subnet boundary (inbound allow operator `/32` + VPC CIDR, deny else) to catch out-of-band console SG mutations.
- **C2/attack traffic stays internal.** Caldera ↔ Sandcat over the private subnet; attack traffic never crosses the public internet.
- **IMDSv2 required + least-privilege instance profile (review H-4).** IMDSv2 stops a *real* attacker/misfired payload from stealing instance-profile creds via SSRF and pivoting into the account. The profile is a **customer-managed inline policy** (not the broad `AmazonSSMManagedInstanceCore`), scoped to specific ARNs: `s3:GetObject` on the artifact bucket prefix, `ssm:GetParameter` on `/crowdsentinel-range/*`, and the SSM/EC2-messages actions only. Tier-2 asserts no instance-profile action uses `Resource: "*"` for S3/SSM.
- **Auditability (review H-5/M-4).** CloudTrail (`enable_log_file_validation`, multi-region) to a separate/locked bucket; SSM session-manager transcripts to S3/CloudWatch; **VPC Flow Logs** on the range VPC for post-incident egress forensics.

> Net: the *boxes* are a shooting range; the *fence around the range* is locked.

---

## 5. Collection design — what is installed and how it ships

**Principle:** Terraform creates infra + an S3 artifact bucket; userdata enables the SSM agent; everything else installs via **SSM Run Command** documents pulling versioned, idempotent install bundles from S3. SSM returns exit codes + stdout the pipeline can assert on, and no inbound RDP/SSH is required.

### 5.1 Windows Server 2022

| Component | Captures | Ships via |
|---|---|---|
| **Sysmon** + SwiftOnSecurity config | Process create (1), network (3), image load (7), registry, WMI, named pipes, DNS (22) | `Microsoft-Windows-Sysmon/Operational` channel |
| **Advanced Audit Policy** | 4688 (process + cmdline), 4624/4625 (logon), 4672, 4720, etc. | Security channel |
| **PowerShell logging** (registry/GPO) | Script-block (4104), module logging, transcription | `PowerShell/Operational` channel |
| **Winlogbeat** + **modules** (`powershell`, `sysmon`, `security`) | Reads Security, System, Application, Sysmon, PowerShell, WMI-Activity channels **and ECS-normalizes them** | **ES `winlogbeat-*`** (ECS) |
| **Velociraptor agent** (Phase 6) | Live artifacts on demand | Velociraptor server |
| **Attack tools** | — | Invoke-Atomic (ART), PurpleSharp, Caldera Sandcat agent |

> **Mandatory (review C1/C2):** Winlogbeat must run `winlogbeat setup --index-management --pipelines` once against the self-managed ES and must enable `winlogbeat.modules`. Without the modules + ingest pipelines, ECS fields like `powershell.file.script_block_text` are never populated and the detection rules return zero hits even though raw events are present.

### 5.2 Ubuntu 22.04 (doubles as SIEM host)

| Component | Captures | Ships via |
|---|---|---|
| **Auditbeat** (auditd module + file-integrity) — **PRIMARY Linux source** | execve, file/identity changes, privilege use, FIM | **ES `auditbeat-*`** (ECS) |
| **auditd** + tightly-curated rules (trimmed Neo23x0 subset) | feeds Auditbeat; keep narrow to avoid flooding a 2 GB-heap node | audit log |
| **Filebeat** | syslog, auth.log | **ES `filebeat-*`** (ECS) |
| **Sysmon for Linux** (`sysmonforlinux`) — **best-effort only (review C4)** | process/network/terminate | syslog → raw `message` strings; needs a custom grok/XML ingest pipeline to be ECS-queryable. **Do not rely on it for Linux detection in v1**; consider dropping it. |
| **Elasticsearch** (Docker — dedicated single-node, **not** the repo's 3-node compose; Kibana omitted) | the sink CrowdSentinel reads | self-hosted, TLS + auth, bound to private IP |
| **Caldera server** (vendored) | orchestrates Windows/Linux abilities | — |
| **Velociraptor server** (Phase 6) | endpoint forensics | — |

### 5.3 Provisioning flow (per host)

```
terraform apply
  └─ VPC / SG / IAM (SSM instance profile) / S3 artifact bucket / EC2
  └─ userdata: install + enable SSM agent, signal ready
       │
SSM Run Command / Association (triggered by TF null_resource or pipeline step)
  └─ pull install bundle from S3 (versioned tarball/zip)
  └─ run idempotent installer (bash on Linux, PowerShell on Windows)
       └─ install Sysmon / Beats / audit / attack-tools; render Beats config
          (ES host + creds injected from SSM Parameter Store)
  └─ return exit code + stdout → pipeline asserts success
```

**Provisioning correctness requirements (from review):**
- **SSM "online" wait, not `apply` completion (review H5):** stock Win Server 2022 / Ubuntu 22.04 AMIs ship the SSM agent, but registration lags launch by 1–3 min. Gate Run Command on `aws ssm describe-instance-information` showing the instance **Online**, not on `terraform apply` returning.
- **Cross-host ordering gate (review H3):** ES on the Linux host must report `_cluster/health` green/yellow on the private subnet **before** the Windows host runs `winlogbeat setup` and starts Beats. Beats starting before the index template exists poisons mappings. Make "Phase 2 ES healthy" a hard precondition of Phase 3.
- **CA distribution for Beats TLS (review H4):** the single-node ES generates a self-signed CA. Export `ca.crt` to SSM Parameter Store / S3 and inject into every Beats `output.elasticsearch.ssl.certificate_authorities`; the operator's CrowdSentinel uses the same CA via `ELASTICSEARCH_CA_CERT`.
- **Windows success oracle (review H2):** SSM Run Command can return exit 0 while a PowerShell installer half-failed. Installers set `$ErrorActionPreference='Stop'` + try/catch + explicit `exit 1`; the authoritative success signals are **service state** (`Get-Service Sysmon/winlogbeat` Running) and **telemetry-lands-in-ES**, not the Run Command exit code alone.

---

## 6. Repo layout

```
crowdsentinel-range/
├── README.md
├── Taskfile.yml                 # task up / task test / task demo / task destroy
├── terraform/
│   ├── versions.tf  main.tf  variables.tf  outputs.tf
│   ├── modules/
│   │   ├── network/             # VPC, subnet, SG locked to operator_cidr (default = auto-detected /32)
│   │   ├── siem_linux/          # EC2 + IAM + userdata + ES/Kibana docker
│   │   ├── windows_host/        # EC2 + IAM + userdata
│   │   └── artifacts/           # S3 bucket + uploaded install bundles
│   └── tests/                   # *.tftest.hcl  (native `terraform test`, mocked provider)
├── provisioning/
│   ├── linux/                   # cloud-init, sysmonforlinux cfg, auditd rules, filebeat/auditbeat yml.tmpl
│   └── windows/                 # bootstrap.ps1, sysmon config, winlogbeat.yml.tmpl, atomic/purplesharp setup
├── scenarios/
│   └── t1059-encoded-powershell.yml   # kill-chain steps + ground-truth techniques + expected detections
├── tests/
│   ├── unit/                    # pytest: manifest parser, Beats-config renderer
│   ├── integration/             # pytest + boto3 + elasticsearch-py: post-apply + E2E detection
│   └── conftest.py
├── .github/workflows/
│   ├── pr.yml                   # FREE: fmt/validate/tflint/checkov/tfsec + terraform test + unit pytest
│   └── integration.yml          # GATED: workflow_dispatch + nightly → apply → integration → ALWAYS destroy
└── docs/plans/                  # gitignored — internal planning docs
```

---

## 7. Test strategy in the pipeline

A four-tier pyramid. **Tiers 1–3 are free and run on every PR; tier 4 costs money, is gated, and always tears down.** This encodes the project's "prove it with real output" discipline as automated tests.

### Tier 1 — Static (every PR, seconds)
- `terraform fmt -check`, `terraform validate`
- **`tflint`** (AWS ruleset)
- **`checkov` + `tfsec`/`trivy config`** — fail on: SG open to `0.0.0.0/0`, unencrypted EBS, IMDSv1 allowed, public S3, missing tags
- **Surgical suppression only (review M-1):** intentional *host-level* findings are suppressed with **inline, per-resource** annotations carrying a justification referencing §4.1 — never file-level or global skips. A CI step counts total suppressions and **fails on any increase** beyond the committed baseline (anti-creep). **Network-level findings (open SG, public S3/AMI/snapshot, unencrypted EBS) are NEVER suppressed.**
- `ansible-lint` / **PSScriptAnalyzer** on provisioning scripts; `yamllint` on scenarios

### Tier 2 — Plan-time contract tests (every PR, free) — `terraform test` with mocked AWS provider
Assert intent without spending:
- exactly 2 EC2 instances; expected instance types / AMIs
- **every SG ingress CIDR == `var.operator_cidr`, never `0.0.0.0/0`** (regression guard on the #1 range mistake)
- **negative case (review C-1):** `plan` with `operator_cidr = ""` or `"0.0.0.0/0"` must FAIL the variable `validation`
- **no SG egress rule is `0.0.0.0/0` protocol `-1`** (egress default-deny, review C-3)
- **VPC endpoints present** for `ssm`, `ssmmessages`, `ec2messages` + S3 gateway endpoint (review C-2)
- **no instance-profile policy action uses `Resource: "*"`** for S3/SSM (least-priv, review H-4); no AMI/snapshot `public = true` (review H-2)
- `metadata_options.http_tokens == "required"` (IMDSv2); EBS `encrypted == true`

### Tier 3 — Provisioning unit tests (every PR, free, no AWS)
- pytest renders **Beats config templates** → assert correct ES host/index + Sysmon channel included
- pytest validates **scenario manifests** against a JSON schema (steps, technique IDs, expected detections present)
- optional **Molecule + Docker** for the Linux role (sysmonforlinux + auditd render) in a container

### Tier 4 — Integration / E2E (gated: nightly + `workflow_dispatch`, real AWS via OIDC)
`terraform apply` into an ephemeral environment, then **pytest + boto3 + elasticsearch-py**:

1. **Infra liveness** — both instances `running`, status checks `ok`, reachable via SSM.
2. **Agent presence** (via SSM Run Command, asserting exit codes/output):
   - Windows: `Get-Service Sysmon`, `Get-Service winlogbeat` Running; PS script-block logging registry key set.
   - Linux: `systemctl is-active sysmon auditd filebeat auditbeat` all active.
3. **Telemetry lands** — poll the range's ES (backoff, ≤5 min): assert `winlogbeat-*` has ≥1 Sysmon EID 1 doc from the Windows host, and `auditbeat-*`/`filebeat-*` have docs from the Linux host. *Real proof collection works.*
4. **End-to-end detection (money test):** trigger a known Atomic test via SSM (`Invoke-AtomicTest T1059.001`, encoded PowerShell), poll ES until the event arrives, **then run `crowdsentinel hunt`/`detect` against that ES and assert it flags the planted technique.** Range → telemetry → CrowdSentinel detection, asserted in CI.
   - **Robustness (review H1):** inject a **unique sentinel string** into the Atomic command line and poll `detect`/`hunt` for *that* sentinel with exponential backoff (not "≥1 doc", which risks matching pre-existing noise or asserting before the index refreshes); force an index `_refresh` before the final assertion.
   - **Rule-type constraint (review M-1/arch):** `crowdsentinel detect` supports only `lucene` and `eql` rule types — pin each scenario's expected-detection rule to one of those; ES|QL rules are out of scope for the automated E2E assertion in v1.
   - **ART only for v1:** keep the asserted money-test on `Invoke-AtomicTest`; PurpleSharp/Caldera are telemetry generators whose detection-assertions come later.
5. **Always-destroy:** `terraform destroy` in an `if: always()` step + a scheduled orphan-sweeper, so a failed run never leaks cost.

### Cost & safety guardrails
- Smallest viable sizes (t3.large Linux for ES headroom, t3.medium Windows); optional spot; auto-stop schedule; AWS Budgets alarm.
- OIDC short-lived creds in CI (no static keys); least-privilege CI role; encrypted remote state.
- **Network-level only** (see §4.1): SG default-deny ingress except operator `/32`; private subnets + SSM Session Manager preferred; egress containment; IMDSv2 required; encrypted EBS; ES never public. **Victim-host hardening is intentionally NOT applied** — host-level scanner findings are baselined with justification, not "fixed".

---

## 8. Phased task list

| Phase | Deliverable | Definition of done (verified, not claimed) |
|---|---|---|
| **0** | Repo scaffold, Taskfile, Terraform skeleton, CI tiers 1–3 green, `docs/plans/` gitignored | `task lint` + `terraform test` + unit pytest pass in CI |
| **1** | Network + 2 bare EC2 + SSM + S3 artifact bucket | `terraform apply` brings up both hosts; pytest confirms SSM reachability; `destroy` clean |
| **2** | Linux instrumentation + ES (single-node docker) | DoD = CrowdSentinel **`hunt`** returns ECS docs on a known field (e.g. `event.module:auditd`) — **not** just `health` (which passes with zero data, review H6); ES TLS+auth enforced |
| **3** | Windows instrumentation (Sysmon + Winlogbeat **modules+setup** + audit + PS logging) | DoD = a planted **PowerShell script-block event is queryable via its ECS field `powershell.file.script_block_text`** (proves modules+pipelines work, review M6) — not merely raw Sysmon EID 1 |
| **4** | Vendored attack engine (ART + PurpleSharp; **Caldera deferred to Phase 7** per the Tier-1/Tier-2 split, §14) + 1 scenario manifest | Atomic T1059.001 (ART only) fires → event in ES → **CrowdSentinel detects it**, asserted by E2E test |
| **5** | `task demo <scenario>` runner (deploy → attack → handoff → assert) + 2–3 more scenarios | one-command reproducible demo; CI nightly green |
| **6 (later)** | Velociraptor server + agents; PCAP capture; then Proxmox/pfSense/VyOS/multi-domain expansion | — |
| **7 (later)** | **Tier-2 autonomous APT emulation** — Caldera + `atomic` + `human` plugins, Sandcat C2 on 443 (§14) | adversary profile runs autonomously → CrowdSentinel detects each kill-chain stage + positions the chain |

> **Attack-emulation tiers (§14):** the **Tier-1** Linux kill-chain (Atomic Red Team) + a lightweight
> standalone benign-activity generator extend Phases 4–5 and **start now** (efficient, no Caldera infra).
> **Tier-2** (Caldera autonomous APT + full `human` obfuscation) is Phase 7, future.

---

## 9. Open sub-decisions (defaults chosen; confirm or override)

1. **ES placement** — default: a **dedicated single-node** Elasticsearch in Docker on the Linux EC2 (Kibana omitted; `xpack.security`+TLS on; bound to private IP). Alternative: Elastic Cloud (deferred). (Revised per review C3/H1.)
2. **Beats vs Elastic Agent** — default: Beats (Winlogbeat/Filebeat/Auditbeat) **with modules enabled + `winlogbeat setup`** for the ECS `winlogbeat-*`/`auditbeat-*` fields CrowdSentinel's rules expect. Elastic Agent + Fleet = later upgrade.
3. **AWS region + budget ceiling** for gated integration runs — needed to size the Budgets alarm.
4. **Repo placement** — new sibling repo `../crowdsentinel-range` vs subdirectory here (recommend sibling repo; keeps the MCP server package clean).
5. **Dedicated AWS account (REQUIRED, not optional — review M-3).** Deploy only in an account used exclusively for this range, under an OU whose SCP denies VPC peering / Transit Gateway. Taskfile pre-apply validates the current account ID against `CROWDSENTINEL_RANGE_ACCOUNT_ID` and aborts on mismatch.
6. **ES + S3 + state hardening (review H-1/H-2/H-3).** ES: `xpack.security.enabled: true`, TLS, bound to the private interface, creds from Parameter Store; an unauthenticated request must return 401. Artifact S3: all four Block-Public-Access flags, SSE, randomized bucket suffix, bucket policy restricted to the instance role ARNs, access logging. Remote state: Block-Public-Access, versioning, `mfa_delete`, bucket policy limited to the CI OIDC role + operator identity; define the CI role's permission boundary explicitly (no `iam:*`/`s3:DeleteBucket` on state).

---

## 10. Risks & mitigations

| Risk | Mitigation |
|---|---|
| **Deliberately-vulnerable host compromised by a *real* internet attacker** (not the simulation) | Private subnets + no public IP + SSM Session Manager; ingress only from operator `/32`; egress containment so it can't be used as a launchpad; isolated/dedicated VPC + account (§4.1) |
| **Real attacker steals instance-profile creds and pivots into the AWS account** | IMDSv2 required; least-privilege instance profile (only the SSM + S3-bundle + Parameter-Store access it needs); dedicated account/OU; CloudTrail |
| **`operator_cidr` detection fails/empty at apply time → SG defaults open** | No variable default + `validation` rejects empty/`0.0.0.0/0`; Taskfile aborts on detection failure before apply; Tier-2 negative test (review C-1) |
| **Private-subnet SSM needs egress → operator adds NAT → egress opens broadly** | VPC interface endpoints (`ssm`/`ssmmessages`/`ec2messages`) + S3 gateway endpoint remove the internet-egress requirement for AWS API traffic (review C-2) |
| **IaC-scanner suppression creep silences a network-level finding** | Inline per-resource suppressions only; CI counts suppressions and fails on increase; network-level findings never suppressed (review M-1) |
| **Offensive tooling in S3/AMI/snapshot leaks publicly** | Block-Public-Access (all four) + SSE + randomized bucket name + role-scoped bucket policy + access logging; Tier-2 asserts no public AMI/snapshot; continuous Config/Security Hub S3-public check (review H-2/M-2) |
| AWS cost leak from failed CI runs | `if: always()` destroy + scheduled orphan-sweeper + Budgets alarm + smallest instances |
| Secrets in Terraform state | SSM Parameter Store SecureString; encrypted remote state; gitignore `.tfvars`/state |
| Windows in-guest config flakiness | SSM Run Command (idempotent) + assert exit codes; avoid inbound RDP |
| ES single-node resource pressure | t3.large; single-node dev config; tune JVM heap; not for production scale |
| Over-permissive SG (range footgun) | Tier-2 `terraform test` regression guard: ingress CIDR must equal `operator_cidr`, never `0.0.0.0/0` |
| IaC scanner flags *intentional* host weakness | Baseline/suppress host-level findings with documented justification; keep strict enforcement on network-level findings only (§4.1, §7) |
| Vendored offensive tool used as a real-world launchpad / liability | Egress allowlist; internal-only C2; isolated VPC; never run against systems you don't own; range is for self-generated telemetry only |
| Vendored tool drift (ART/Caldera versions) | Pin versions in the S3 install bundle; Renovate/dependabot on pins |

---

## 11. Future expansion (post-v1)

Once the AWS vertical slice proves the pipeline, expand toward the original vision on a hypervisor that supports edge devices:

- **Platform:** Proxmox VE (via `bpg/proxmox` Terraform provider) or libvirt/KVM (`dmacvicar/libvirt`).
- **Edge:** VyOS router + pfSense (FreeBSD) firewall + multiple L2 segments (DMZ / CORP / SOC), deny-by-default.
- **AD:** multi-domain/forest, vendoring **GOAD** content for vulnerable AD; BadBlood for realistic population.
- **More sinks:** Velociraptor server + agents everywhere; pfSense traffic mirror → Zeek/PCAP sink feeding CrowdSentinel's PCAP tools.
- **Optionally:** evaluate **Ludus** as the Proxmox substrate (VyOS router + VLAN segmentation + Ansible roles out of the box) with CrowdSentinel scenario packs layered on top.

---

## 12. Companion CrowdSentinel feature backlog (separate from the range)

Tracked here so they aren't lost; not part of the range project:
- Case/incident management wrapper around investigation state; export to **MISP event** + **STIX 2.1**.
- Live **Sigma → ES|QL/EQL/Lucene** compilation (pysigma) so one rule hunts EVTX *and* live ES.
- Detection-as-code validation loop (which of the 6,060 rules *should* fire for a technique; verify against range data).
- Timeline fusion (ES + Velociraptor + PCAP + EVTX → one super-timeline).
- MITRE ATT&CK Navigator layer export from an investigation.
- IR report generation (NIST 800-61 structure) from investigation state.
- OpenCTI / MISP intel ingest (pull intel in, not just enrich out).

---

## 13. Review findings (sub-agent review, 2026-05-31)

Two sub-agents reviewed this plan against the codebase: an **architecture/functionality** pass (grounded in `docker-compose-elasticsearch.yml`, `src/clients/__init__.py`, `src/cli/main.py` `_cmd_detect`, and a representative PowerShell detection rule) and a **security** pass (network/infra threat model only — victim-host weakness is intentional). The CRITICAL/HIGH items are already folded into §3–§10 above; this section is the authoritative record.

### Architecture / functionality

| ID | Sev | Finding | Fix (folded into) |
|---|---|---|---|
| C1 | CRITICAL | "No field-mapping needed" is false — rules query ECS fields (`powershell.file.script_block_text`, `event.category`, `host.os.type`) produced only by Winlogbeat **modules**, not raw channel forwarding | enable `winlogbeat.modules` (§3, §5.1) |
| C2 | CRITICAL | Self-managed ES (no Fleet) needs a one-time `winlogbeat setup --index-management --pipelines`; omitted | mandatory setup step (§5.1, §5.3) |
| C3 | CRITICAL | Repo's `docker-compose-elasticsearch.yml` is a 3-node + Kibana ~4 GB cluster → OOMs t3.large with Caldera+Beats | dedicated single-node compose, Kibana omitted, heap pinned (§4, §5.2) |
| C4 | CRITICAL | Sysmon-for-Linux → syslog → Filebeat yields raw `message` strings, not ECS — no Linux Sysmon rule matches without a custom pipeline | Auditbeat is the PRIMARY Linux source; Sysmon-for-Linux best-effort/drop for v1 (§5.2) |
| H1 | HIGH | Money-test has an index-refresh/latency race; "≥1 doc" poll is unsafe | unique sentinel + backoff + `_refresh` (§7 Tier-4) |
| H2 | HIGH | SSM Run Command can return exit 0 while a PowerShell installer half-failed | `$ErrorActionPreference='Stop'`; service-state + telemetry are the real oracle (§5.3) |
| H3 | HIGH | No cross-host gate: Windows Winlogbeat depends on Linux ES being healthy first | Phase 2 ES-healthy is a hard precondition of Phase 3 (§5.3) |
| H4 | HIGH | Beats need the ES self-signed CA to ship over TLS; CA distribution unspecified | export `ca.crt` to Parameter Store, inject into Beats (§5.3) |
| H5 | HIGH | SSM registration lags launch 1–3 min; private subnet needs `ssm`/`ssmmessages`/`ec2messages` + S3 VPC endpoints | "online" wait + VPC endpoints (§4.1, §5.3) |
| H6 | HIGH | Phase 2 DoD `health` passes with zero data/broken mappings | DoD = `hunt` on a known ECS field (§8) |
| M1 | MED | `detect` supports only lucene/eql — ES\|QL rules error | pin scenario rules to lucene/eql (§7 Tier-4) |
| M2 | MED | PurpleSharp/Caldera bundled but unmapped to assertions | ART-only money test for v1 (§7, §8) |
| M3 | MED | Broad auditd ruleset can flood the 2 GB node under attack load | curate tightly (trimmed Neo23x0); ILM/refresh caps (§5.2) |
| M4 | MED | §1 overstates v1 ("all sources") when v1 is ES-only | scoping clarified; consider cheap EVTX export (`wevtutil epl`→S3) in Phase 3 to exercise Chainsaw/Sigma |
| M5 | MED | Operator-`/32` auto-detect breaks for CI/roaming | derive per-run in CI, or run ES assertions in-VPC via SSM port-forward (§7, §9) |
| M6 | MED | Phase 3 DoD (raw EID 1) can pass while Phase 4 (module fields) fails | move module-field assertion into Phase 3 DoD (§8) |

### Security (network/infra threat model)

| ID | Sev | Finding | Fix (folded into) |
|---|---|---|---|
| C-1 | CRITICAL | `var.operator_cidr` has no fail-closed guarantee — empty/failed detection could resolve open | no default + `validation` + Taskfile pre-apply gate + Tier-2 negative test (§4.1, §7, §10) |
| C-2 | CRITICAL | Private-subnet SSM requires VPC endpoints; unspecified → forces public IP/NAT (contradicts design) | `ssm`/`ssmmessages`/`ec2messages` interface + S3 gateway endpoints (§4.1) |
| C-3 | CRITICAL | "NAT allowlist" isn't an AWS primitive; egress surface undefined for C2-running hosts | egress default-deny at SG+NACL; explicit allow CIDRs; prefer zero internet egress via endpoints (§4.1) |
| H-1 | HIGH | ES TLS/auth/bind not specified — dev-mode ES + an SG slip = unauth exposure | `xpack.security`+TLS, private-IP bind, 401 without creds (§9) |
| H-2 | HIGH | S3 artifact bucket: only "Block Public Access" named; policy/SSE/AMI+snapshot visibility unspecified | all four BPA flags, SSE, role-scoped policy, no public AMI/snapshot, access logging (§9, §10) |
| H-3 | HIGH | Remote state: locking/CI-role scope/versioning/MFA-delete unspecified | versioning + mfa_delete + restricted policy + explicit CI permission boundary (§9) |
| H-4 | HIGH | Instance profile uses broad `AmazonSSMManagedInstanceCore`; S3/SSM scope unbounded | customer-managed inline policy, ARN-scoped; Tier-2 no-`Resource:*` assertion (§4.1, §7) |
| H-5 | HIGH | CloudTrail/SSM session logging mentioned, not required/locked | multi-region CloudTrail + log-file validation to a locked bucket; session transcripts (§4.1) |
| M-1 | MED | Broad checkov/tfsec suppression could silence network findings | inline per-resource suppress only; anti-creep CI count (§7 Tier-1) |
| M-2 | MED | Offensive tooling leakage via public S3/AMI | randomized bucket name, object tagging, continuous Config/Security Hub check (§10) |
| M-3 | MED | Dedicated account "recommended" → must be REQUIRED | account-ID pre-apply check (§4.1, §9) |
| M-4 | MED | No VPC Flow Logs for egress forensics | enable Flow Logs on the range VPC (§4.1) |
| M-5 | MED | NACLs named as a layer without rules | concrete subnet NACL mirroring SG logic (§4.1) |

---

## 14. Attack emulation — cyber kill chain / APT simulation (Tier 1 now, Tier 2 future)

Decision (research-backed, 2026-06-06): use **Atomic Red Team (ART)** as the technique
*content* and **MITRE Caldera** as the *orchestrator / C2 / noise* — complementary, not
either/or. Caldera's [`atomic` plugin](https://github.com/mitre/atomic) imports **all** ART
tests as Caldera abilities, so we never maintain two attack engines: **ART = content, Caldera
= chaining + live C2 + human noise.**

| | Atomic Red Team | MITRE Caldera |
|---|---|---|
| Model | ~1,225 atomic tests / 261 techniques; operator sequences them | autonomous adversary *profiles* (chained, decision logic) |
| Infra | **agentless, zero infra** — trivially baked-in | server + Sandcat agent |
| APT realism | sequence of techniques; **no live C2** | **live C2 beacon** + autonomy = believable APT |
| Victim log noise | runs on victim (noisier) | server-side isolation (cleaner victim logs) |
| Obfuscation | — | **`human` plugin**: continuous randomized benign activity |
| ATT&CK content | richest library | imports ART via the `atomic` plugin |

### Tier 1 — START NOW (efficient, baked into spin-up, no Caldera infra)

**1. ART curated Linux kill-chain** — a one-shot scenario run after spin-up:
- Runner: Invoke-AtomicRedTeam on PowerShell Core (consistent with the Windows-phase
  Invoke-Atomic adoption); ART atomics version **pinned** in the S3 bundle (vendored-tool drift risk).
- Curated, **non-destructive**, ATT&CK-mapped ordered set; each technique aligned to an existing
  range detection (auditd rule key / sysmon-for-linux event):

  | Kill-chain stage | Atomics (examples) | Detected by |
  |---|---|---|
  | Execution | T1059.004 bash, T1059.006 python | auditd `exec`, sysmon ProcessCreate |
  | Persistence | T1053.003 cron, T1543.002 systemd service, T1546.004 .bashrc | auditd `cron`/`systemd`, sysmon |
  | Priv-esc | T1548.003 sudo, T1548.001 setuid | auditd `privesc`/`identity` |
  | Credential access | T1003.008 /etc/passwd+shadow, T1552.001 creds-in-files | auditd `identity`, sysmon FileRead |
  | Defense evasion | T1070.002/.004 log+file deletion, T1222.002 chmod | auditd, sysmon |
  | Discovery | T1087 accounts, T1082 system, T1057 process, T1046 net-scan | auditd `exec`, sysmon |
  | C2 (simulated) | T1071.001 web, T1105 ingress tool transfer (wget/curl) | sysmon Network, filebeat |
  | Collection/Exfil | T1560 archive, T1048 exfil-over-protocol | sysmon, auditd |

- Each scenario ends with a CrowdSentinel `hunt`/`detect` assertion + `analyze_kill_chain_stage`
  (extends the Phase-4 sentinel E2E pattern to Linux).
- **Cleanup:** run ART `-Cleanup` after each scenario so the box stays reusable; provide a
  cleanup-only mode. **Safety:** destructive atomics excluded; box is disposable + egress-restricted
  (NAT 80/443/53).

**2. Real MITRE `human` (`pyhuman`) for benign noise — the Tier-1 addition:**

> **STATUS (current): `pyhuman` is DISABLED at spin-up.** It is vendored but `install_human`
> is commented out in `install.sh` (it overloaded the box alongside ES+Beats+Sysmon+ART).
> The active Tier-1 emulation is the ART kill-chain only; the benign-noise generator below is
> the design intent, to be re-enabled once right-sized. This matches §15 ("pyhuman is NOT baked").
- We use the **actual [`mitre/human`](https://github.com/mitre/human) agent**, not a stand-in. Its
  behaviour engine `pyhuman/human.py` runs **fully standalone** — argparse takes only
  `--clustersize`, `--taskinterval`, `--taskgroupinterval`, `--extra`; **no Caldera server, no C2
  callback**. Caldera's GUI merely *generates* a start command — it is required neither at build nor
  at runtime. (Verified against the repo, 2026-06-06.)
- **Vendor a version-pinned copy of `pyhuman/`** into the range bundle (`provisioning/linux/human/`),
  run it via **systemd** as a low-priv user, headless. No Caldera in Tier 1.
- Host deps (install.sh): `python3` + `virtualenv`; `pip install -r pyhuman/requirements.txt`
  (selenium, webdriver-manager, beautifulsoup4, pyautogui, lxml…); **Google Chrome** (headless) —
  `webdriver-manager` auto-fetches the matching chromedriver.
- Behaviours (real pyhuman workflows, Linux-relevant): `browse_web`, `google_search`,
  `browse_youtube`, `download_files`, `execute_command`, `spawn_shell` (desktop-only ms_paint/office
  skipped on the headless host). Tunable via `--taskinterval` / `--clustersize`.
- Telemetry: real Chrome + shell processes + outbound web → auditd execve + sysmon-for-linux
  ProcessCreate/Network + filebeat → ES — i.e. more **baseline** activity to detect against.
- Tier-1 vs Tier-2: Tier 1 runs this `pyhuman` engine **standalone** (zero infra). Tier 2's Caldera
  `human` plugin runs the **same engine** but *centrally managed* by the Caldera server — so they
  share the engine; Tier 2 only adds orchestration + red-ops integration.

Baked-in: the benign generator runs continuously (systemd timer) from spin-up; the ART kill-chain is
a triggered one-shot scenario via the `task demo` / scenario runner (Phase 5).

### Tier 2 — FUTURE PHASES (high-fidelity autonomous APT + full obfuscation)

- **Caldera server** operator-side (never on the victim — server-side isolation keeps victim logs
  clean). **C2 over 443** to fit the range's NAT egress (80/443/53); otherwise an SG/NACL/NAT change
  is required — this C2 path is the key new infra item.
- **Sandcat agent** baked into the Linux spin-up; beacons to the C2 → live C2 telemetry
  (sysmon-for-linux Network events + the range's PCAP/beaconing detection — the dimension ART can't give).
- **`atomic` plugin**: import the Tier-1 ART Linux atomics as Caldera abilities → reuse the same
  content inside autonomous, chained adversary profiles (APT narrative with decision logic).
- **`human` plugin (Caldera-managed)**: the **same `pyhuman` engine Tier 1 already runs**, but
  orchestrated by the Caldera server — a fleet of humans, GUI tuning, and integration with the
  adversary ops (humans active *during* the red operation for obfuscation). Tier 2 adds central
  management + red-ops integration on top of the Tier-1 standalone human.
- **Adversary profiles** emulating named APT kill chains; assert CrowdSentinel detects each stage and
  positions the chain (`analyze_kill_chain_stage`).
- Slot into Phase 6+ (with Velociraptor/PCAP) or a dedicated **Phase 7 — autonomous APT emulation**.

### Alternatives considered (and why ART + Caldera win)
- **Stratus Red Team** — cloud/k8s attack emulation, not host-level Linux APT.
- **Sliver / Mythic / Havoc** — real C2 frameworks: higher C2 fidelity but no ATT&CK-mapped TTP
  library and more operational/dual-use; Caldera's emulation model fits a *detection* range better.
- **PurpleSharp** — Windows-only (already in the Windows phase).

### Detection alignment (both tiers)
Host TTPs → auditbeat (auditd execve/identity/privesc/cron/systemd rules) + sysmon-for-linux
(ProcessCreate/Network/File) + filebeat. C2/beaconing (Tier 2) → sysmon-for-linux Network events +
PCAP beaconing tools. Every scenario ends with a CrowdSentinel hunt/detect assertion + kill-chain
positioning (the mandatory analysis workflow).

---

## 15. Golden image (Packer) — bake once, spin up in minutes

> **STATUS: DEFERRED — technical debt. Do NOT build (tracked in
> [crowdsentinel-range#4](https://github.com/thomasxm/crowdsentinel-range/issues/4)).**
> A baked AMI is a standing EBS snapshot that bills *outside* the `make destroy` lifecycle, and
> the range must stay fully ephemeral. The slow/fragile spin-up that motivated this is largely
> solved (PowerShell dropped → atomics rendered to bash; apt pinned to IPv4; S3 race fixed; ES
> `.env` hardening). Revisit only with an ephemeral-friendly approach (build+deregister within
> one lifecycle, or S3-prestaged `.deb`s) — a persistent manually-managed AMI is rejected. The
> section below is retained as the design reference for that future, ephemeral-only revisit.

**Problem:** every `make up` re-installs Docker + the ES image, Sysmon, pwsh + ART (~100s of MB),
Chrome, and Beats at boot → ~30 min, opaque (SSM RunCommand is request/response, not a live log
stream), and fragile under load. Windows would double it.

**Fix:** build **golden AMIs** with Packer so spin-up = boot → start services → seed ≈ **3–5 min**.
**Rule: validate the current runtime build FIRST** — a real `make up` proving every collector, the
logs, and the seed work — then bake the image *from a known-good build*. Never bake from an
unverified build.

**Secure pattern (adopted from `dm-images/linux/aws_ubuntu_generic.pkr.hcl`):**
- Pinned Packer plugins + pinned source AMI (Canonical owner-ID, `most_recent`).
- Build in a **dedicated, tagged build VPC/subnet** (`isDefault:false`), with an **ephemeral temp SG
  scoped to the operator /32** (never `0.0.0.0/0`).
- **`install.sh` is the bake provisioner** — the *same* script, run **once at bake** instead of every
  spin-up; the `packer build` streams its output live (the real-time logs we want).
- **InSpec/validation pass before + after** provisioning (security baseline + "did the services come
  up?") → fail the build if not.
- **Provenance**: build tags + a `manifest` post-processor (source AMI id, version, git SHA).
- **`promote-ami.py` / `clean-ami.py`** lifecycle (promote a validated AMI to a stable tag; prune old).

**Range-specific hardening (stricter than dm's generic image — it carries offensive tooling):**
- **Encrypt the AMI** (`encrypt_boot=true` + KMS) and keep it **private** (no `ami_users` sharing) —
  per §9/§10 "no public AMI/snapshot".
- **IMDSv2 required** on the builder.
- Bake: Docker + ES 8.15.3 image, Sysmon-for-Linux + config, pwsh + Invoke-AtomicRedTeam + a
  **curated atomics subset** (not the whole repo clone — saves size/time), Beats. **pyhuman is NOT
  baked** (disabled until right-sized; a separate opt-in toggle later).
- `install.sh` must be **idempotent** (it already guards with `command -v` / dir checks): on a baked
  AMI it SKIPS installs and just starts services + extracts the ES CA + beat keystore + seeds.

**Sizing:** t3.large for the running range (ES + Beats + Sysmon + ART; + pyhuman once re-enabled).
**Windows:** same approach later — Phase-3 `bootstrap.ps1` as the bake provisioner → Windows golden AMI.
**Phasing:** validate current build (now) → Packer Linux AMI → Windows AMI (Phase 3+).
**Cost:** one builder instance ~30 min/bake (~$0.03) + ~$0.50/mo AMI snapshot storage; saves ~25 min
per spin-up thereafter.

---

## References

- Splunk Attack Range — https://github.com/splunk/attack_range ; v5 guide https://www.splunk.com/en_us/blog/security/splunk-attack-range-v5-security-lab-guide.html
- Adaz — https://github.com/christophetd/Adaz ; https://blog.christophetd.fr/automating-the-provisioning-of-active-directory-labs-in-azure/
- PurpleCloud — https://github.com/iknowjason/PurpleCloud
- AutomatedEmulation (chosen base) — https://github.com/iknowjason/AutomatedEmulation
- GOAD — https://github.com/Orange-Cyberdefense/GOAD
- Ludus — https://gitlab.com/badsectorlabs/ludus ; GOAD on Ludus https://docs.ludus.cloud/docs/environment-guides/goad/
- DetectionLab (unmaintained since 2023-01-01) — https://github.com/clong/DetectionLab
- VyOS-on-Proxmox Terraform module — https://github.com/dmbrownlee/proxmox-vyos-router
- Atomic Red Team — https://github.com/redcanaryco/atomic-red-team ; Invoke-AtomicRedTeam — https://github.com/redcanaryco/invoke-atomicredteam
- MITRE Caldera — https://github.com/apache/caldera ; `atomic` plugin (ART import) — https://github.com/mitre/atomic ; `human` plugin (benign noise) — https://github.com/mitre/human
- Open-source adversary-emulation comparison — https://arxiv.org/html/2408.15645v1 ; https://www.picussecurity.com/resource/blog/data-driven-comparison-between-open-source-adversary-emulation-tools
