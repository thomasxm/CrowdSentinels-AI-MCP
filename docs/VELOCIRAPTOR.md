# Velociraptor integration (live endpoint forensics)

_Moved from the README; see [README.md](../README.md) for the overview._

CrowdSentinel integrates with [Velociraptor](https://docs.velociraptor.app/) for live endpoint forensic artefact collection. When configured, 25 Velociraptor tools and 3 SIEM-to-endpoint pivot tools become available (the other 2 cross-correlation tools, `correlate_by_time` and `build_unified_timeline`, are always there).

### Setup

1. On the Velociraptor server, make an API client config and copy it to the CrowdSentinel
   machine over a secure channel:
   ```bash
   velociraptor config api_client --name crowdsentinel --role administrator,api \
     --config server.config.yaml api_client.yaml
   ```
2. On the CrowdSentinel machine, install the extra and connect:
   ```bash
   pip install 'crowdsentinel-mcp-server[velociraptor]'
   crowdsentinel velociraptor connect ~/api_client.yaml   # one API call, then a private copy
   crowdsentinel velociraptor status                      # which config is in use
   ```
   `./setup.sh` and `crowdsentinel setup` ask for the file when Velociraptor is installed, and the
   MCP tool `connect_velociraptor` does the same from a conversation. The copy lands in
   `~/.crowdsentinel/velociraptor/api_client.yaml` (mode 600) and the server loads it at start;
   restart it after connecting. A config the server rejects is not kept. Setting
   `VELOCIRAPTOR_API_CONFIG` to a file still works and wins over the stored copy.

### Connecting to a remote Velociraptor server

In incident response the Velociraptor server is a remote host, with its clients on the endpoints
under investigation. CrowdSentinel talks only to the server's API (gRPC, port 8001), never to the
endpoints. That API listens on `127.0.0.1` by default (`API.bind_address` in the server's
`server.config.yaml`), so from the CrowdSentinel machine use one of:

- **A tunnel (keeps the API on loopback):** `ssh -N -L 8001:127.0.0.1:8001 admin@vr-server`, and
  leave `api_connection_string: 127.0.0.1:8001` in `api_client.yaml`. The cyber range does the same
  over an AWS SSM port forward.
- **A reachable API:** set `API.bind_address` to an interface the CrowdSentinel machine can reach,
  restart the server, limit port 8001 to that machine with a firewall, and set
  `api_connection_string: vr-server:8001` in `api_client.yaml`.

`api_client.yaml` holds the client certificate and key that give administrator access to the
server: copy it over a secure channel and keep it private (`chmod 600`). Tested 2026-12-06 with
Velociraptor 0.76.6 and CrowdSentinel 0.7.2 from PyPI (the reachable-API way): the 28 tools
registered, `velociraptor_list_clients` showed the enrolled endpoint, and a `Linux.Sys.Users`
collection returned its accounts.

### Available Tools

| Category | Tools | Use Case |
|:---------|:------|:---------|
| **Discovery** | `velociraptor_client_info`, `velociraptor_list_clients`, `velociraptor_list_artifacts` | Resolve hostnames, enumerate enrolled endpoints, discover available artefacts |
| **Generic Collection** | `velociraptor_collect_artifact`, `velociraptor_get_collection_results` | Collect any Velociraptor artefact and fetch its results |
| **Live State** | `velociraptor_pslist`, `velociraptor_netstat`, `velociraptor_users`, `velociraptor_groups`, `velociraptor_mounts` | Running processes, active network connections, accounts, groups, mounted volumes |
| **Execution Evidence** | `velociraptor_prefetch`, `velociraptor_amcache`, `velociraptor_shimcache`, `velociraptor_userassist`, `velociraptor_bam`, `velociraptor_srum` | Forensic proof of programme execution and resource usage |
| **Persistence** | `velociraptor_services`, `velociraptor_scheduled_tasks`, `velociraptor_autoruns` | Service, scheduled task, and autorun persistence mechanisms |
| **User Activity** | `velociraptor_shellbags`, `velociraptor_recentdocs`, `velociraptor_lnk`, `velociraptor_evidence_of_download` | User browsing, document access, link files, file downloads |
| **Filesystem & Logs** | `velociraptor_ntfs_mft`, `velociraptor_evtx` | MFT search by name/path/timestamp, remote EVTX queries |
| **Cross-Correlation** | `correlate_siem_with_endpoint`, `endpoint_to_siem_pivot`, `endpoint_hunt_from_ioc`, `correlate_by_time`, `build_unified_timeline` | Validate SIEM findings on endpoints, pivot from endpoint IoCs to fleet-wide SIEM searches, unified timelines |

### Cross-Source IoC Sharing

IoCs extracted from Velociraptor artefacts are automatically captured into the active investigation alongside SIEM, Chainsaw, and Wireshark findings. Use `get_shared_iocs` to retrieve the combined indicator set for cross-source correlation.

```
SIEM (Elasticsearch)          Endpoint (Velociraptor)
       │                              │
  hunt_by_timeframe()         velociraptor_pslist()
       │                              │
  auto_capture ──────► Investigation State ◄────── auto_capture
                              │
                     get_shared_iocs()
```

### DFIR Knowledge Resources

9 MCP resources provide structured investigation reference data directly to connected AI agents:

| Resource | Content |
|:---------|:--------|
| `crowdsentinel://investigation-workflow` | Mandatory 4-phase IR workflow |
| `crowdsentinel://ioc-reference` | IoC types ranked by Pyramid of Pain |
| `crowdsentinel://ioc-reference/data` | Machine-readable IoC reference data |
| `crowdsentinel://cross-correlation-playbooks` | 5 investigation playbooks (suspicious process, brute force, lateral movement, persistence, exfiltration) |
| `crowdsentinel://velociraptor-guide` | Artefact reference tables and "found X in SIEM → check Y on endpoint" decision tree |
| `crowdsentinel://data-sources` | All data source capabilities and investigation decision matrix |
| `crowdsentinel://tool-recommendations` | Which tool to reach for at each investigation step |
| `crowdsentinel://schemas` | Supported log-source schemas (ECS, Sysmon, Windows Security, auditd, Zeek, …) |
| `crowdsentinel://schemas/list` | Machine-readable schema listing |

---

<a name="documentation"></a>
