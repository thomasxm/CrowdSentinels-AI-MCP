# Roadmap

_Moved from the README; see [README.md](../README.md) for the overview._

| Feature | Status | Description |
|:--------|:------:|:------------|
| **Velociraptor Integration** | **Done** | 25 live endpoint forensics tools + 5 cross-correlation tools via the Velociraptor API |
| **osquery Integration** | **Done** | SQL-based local host forensics (processes, sockets, users, ad-hoc queries) |
| **Encoded-Command Deobfuscation** | **Done** | Recover IoCs hidden in encoded commands: stdlib core plus every chepy decoding operation, built in, automatic and by recipe |
| **Threat Intel Enrichment** | **Done** | IoC enrichment via Shodan InternetDB, VirusTotal, AbuseIPDB, ThreatFox + STIX 2.1 export |
| **MISP Integration** | **Done** | Export investigation IoCs as MISP events, search MISP attributes (offline JSON export without a server) |
| **Zeek Integration** | Partial | Zeek logs indexed into ES are hunted via the data-driven schema registry; native NSM integration planned |
| **Wazuh Integration** | Planned | Open-source EDR/XDR - its indexer is OpenSearch-based, so CrowdSentinel's existing OpenSearch client can hunt Wazuh alerts and agent telemetry |
| **Splunk Integration** | Planned | Add Splunk as a data source alongside Elasticsearch |
| **Sigma Rule Converter** | Planned | Convert Sigma rules to native ES/Splunk queries |
| **Case Management** | Planned | Export investigations to TheHive, JIRA |
| **Custom Rule Builder** | Planned | Create detection rules via natural language |

See [CHANGELOG.md](../CHANGELOG.md) for detailed version history.

---
