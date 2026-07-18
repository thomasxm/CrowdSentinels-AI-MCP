"""Deterministic test data for the live tiers.

A fixed, minimal winlogbeat-style attack scenario so every query in the
integration/api/e2e tiers has a deterministic request AND response:

- 3x event.code 4625 (failed logon) from the same source IP  -> brute force
- 1x event.code 4104 (PowerShell script block, encoded)       -> execution
- 1x event.code 4688 (process creation, whoami)               -> discovery

Timestamps are fixed constants: assertions can rely on exact counts and
exact document IDs, never on wall-clock time.
"""

from .es_container import ESEndpoint

SEED_INDEX = "cs-suite-winlogbeat-test"
ATTACKER_IP = "203.0.113.66"  # TEST-NET-3, never routable
VICTIM_HOST = "cs-suite-victim-01"

SEED_DOCS: list[dict] = [
    {
        "_id": f"cs-suite-4625-{i}",
        "@timestamp": f"2026-01-15T10:0{i}:00.000Z",
        "event": {"code": "4625", "action": "logon-failed", "category": ["authentication"], "outcome": "failure"},
        "source": {"ip": ATTACKER_IP},
        "user": {"name": "administrator"},
        "host": {"name": VICTIM_HOST},
        "winlog": {"channel": "Security", "event_id": 4625},
        "message": f"An account failed to log on. Attempt {i} from {ATTACKER_IP}",
    }
    for i in range(1, 4)
] + [
    {
        "_id": "cs-suite-4104-1",
        "@timestamp": "2026-01-15T10:05:00.000Z",
        "event": {"code": "4104", "action": "script-block-logged", "category": ["process"]},
        "host": {"name": VICTIM_HOST},
        "winlog": {"channel": "Microsoft-Windows-PowerShell/Operational", "event_id": 4104},
        "powershell": {"file": {"script_block_text": "powershell -enc SQBFAFgA"}},
        "message": "Creating Scriptblock text: powershell -enc SQBFAFgA",
    },
    {
        "_id": "cs-suite-4688-1",
        "@timestamp": "2026-01-15T10:06:00.000Z",
        "event": {"code": "4688", "action": "process-created", "category": ["process"]},
        "host": {"name": VICTIM_HOST},
        "process": {"name": "whoami.exe", "command_line": "whoami /all"},
        "winlog": {"channel": "Security", "event_id": 4688},
        "message": "A new process has been created: whoami.exe",
    },
]

FAILED_LOGON_COUNT = 3
TOTAL_SEED_DOCS = len(SEED_DOCS)


def _client_for(endpoint: ESEndpoint):
    from elasticsearch import Elasticsearch

    kwargs: dict = {"hosts": [endpoint.url], "request_timeout": 30}
    if endpoint.auth:
        kwargs["basic_auth"] = endpoint.auth
    if endpoint.url.startswith("https"):
        kwargs["verify_certs"] = False
    return Elasticsearch(**kwargs)


def seed_index(endpoint: ESEndpoint) -> str:
    """(Re)create SEED_INDEX with the deterministic dataset. Returns index name."""
    es = _client_for(endpoint)
    try:
        if es.indices.exists(index=SEED_INDEX):
            es.indices.delete(index=SEED_INDEX)
        es.indices.create(
            index=SEED_INDEX,
            mappings={
                "properties": {
                    "@timestamp": {"type": "date"},
                    "event": {"properties": {"code": {"type": "keyword"}}},
                    "source": {"properties": {"ip": {"type": "ip"}}},
                    "host": {"properties": {"name": {"type": "keyword"}}},
                    "process": {"properties": {"name": {"type": "keyword"}}},
                    "message": {"type": "text"},
                }
            },
        )
        for doc in SEED_DOCS:
            body = {k: v for k, v in doc.items() if k != "_id"}
            es.index(index=SEED_INDEX, id=doc["_id"], document=body)
        es.indices.refresh(index=SEED_INDEX)
        count = es.count(index=SEED_INDEX)["count"]
        if count != TOTAL_SEED_DOCS:
            raise RuntimeError(f"Seeding failed: expected {TOTAL_SEED_DOCS} docs, found {count}")
        return SEED_INDEX
    finally:
        es.close()


def delete_index(endpoint: ESEndpoint) -> None:
    """Remove the seed index (BYO clusters must be left clean)."""
    es = _client_for(endpoint)
    try:
        if es.indices.exists(index=SEED_INDEX):
            es.indices.delete(index=SEED_INDEX)
    finally:
        es.close()
