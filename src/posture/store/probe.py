"""What is installed in Elasticsearch, compared with what posture needs (shared by setup and doctor).

The writer key can read templates and ILM policies (`monitor`, `read_ilm`) and check its own
privileges, so a probe needs no admin key: setup uses the admin key only to change things. Roles
can only be read with the admin key, so they are probed only when one is given.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.posture.config.models import ElasticsearchStoreConfig
from src.posture.errors import StoreError
from src.posture.store.assets import (
    WRITER_INDEX,
    Asset,
    desired_assets,
    desired_fields,
    field_paths,
    findings_pattern,
    findings_stream,
    installed_version,
)
from src.posture.store.client import EsClient, path

MIN_MAJOR = 8


@dataclass(frozen=True)
class AssetState:
    asset: Asset
    installed: str | None  # its _meta.version, None if absent

    @property
    def current(self) -> bool:
        return self.installed == self.asset.version


def cluster_info(client: EsClient) -> tuple[str, str]:
    """(version, cluster uuid); StoreError for OpenSearch, versions before 8, or a refused key."""
    reply = client.request("GET", "/")
    if not reply.ok:
        raise StoreError(f"Elasticsearch refused the key: {reply.reason()}")
    body = reply.body if isinstance(reply.body, dict) else {}
    version = body.get("version", {}) if isinstance(body.get("version"), dict) else {}
    if version.get("distribution") == "opensearch":
        raise StoreError("OpenSearch is not supported yet: posture needs Elasticsearch 8 or later")
    number = str(version.get("number", "0"))
    major = number.split(".")[0]
    if not major.isdigit() or int(major) < MIN_MAJOR:
        raise StoreError(f"Elasticsearch {number}: posture needs version {MIN_MAJOR} or later")
    return number, str(body.get("cluster_uuid", "unknown"))


def check_cluster(client: EsClient) -> str:
    number, uuid = cluster_info(client)
    return f"{number} ({uuid})"


def asset_states(
    config: ElasticsearchStoreConfig, client: EsClient, *, roles: bool, tenant: str
) -> tuple[AssetState, ...]:
    states = []
    for asset in desired_assets(config, tenant):
        if asset.kind == "role" and not roles:
            continue
        reply = client.request("GET", path(*asset.api_path))
        if reply.status == 404:
            states.append(AssetState(asset, None))
        elif reply.ok:
            states.append(AssetState(asset, installed_version(asset.kind, asset.name, reply.body)))
        else:
            raise StoreError(f"cannot read {asset.kind} {asset.name}: {reply.reason()}")
    return tuple(states)


def writer_privileges(config: ElasticsearchStoreConfig, client: EsClient, tenant: str) -> list[str]:
    """Index privileges the key lacks on this tenant's findings stream (empty: it can write them)."""
    stream = findings_stream(config, tenant)
    body = {"index": [{"names": [stream], "privileges": list(WRITER_INDEX)}]}
    reply = client.request("POST", "/_security/user/_has_privileges", body)
    if not reply.ok:
        raise StoreError(f"cannot check the writer key's privileges: {reply.reason()}")
    granted = reply.body.get("index", {}).get(stream, {}) if isinstance(reply.body, dict) else {}
    return [privilege for privilege in WRITER_INDEX if granted.get(privilege) is not True]


def write_indices(config: ElasticsearchStoreConfig, client: EsClient) -> list[str]:
    """The write index of every findings data stream."""
    reply = client.request("GET", f"/_data_stream/{findings_pattern(config)}")
    if reply.status == 404:
        return []
    if not reply.ok or not isinstance(reply.body, dict):
        raise StoreError(f"cannot list the findings data streams: {reply.reason()}")
    found = []
    for stream in reply.body.get("data_streams") or []:
        indices = (stream or {}).get("indices") or []
        if indices and isinstance(indices[-1], dict) and indices[-1].get("index_name"):
            found.append(str(indices[-1]["index_name"]))
    return sorted(found)


def mapping_gaps(config: ElasticsearchStoreConfig, client: EsClient) -> dict[str, int]:
    """Write indices of the findings streams that lack fields of the current mapping (index ->
    how many): created before a mapping change, or after a propagation that did not finish."""
    gaps = {}
    wanted = desired_fields()
    for index in write_indices(config, client):
        reply = client.request("GET", path(index, "_mapping"))
        if not reply.ok or not isinstance(reply.body, dict):
            raise StoreError(f"cannot read the mapping of {index}: {reply.reason()}")
        body: Any = reply.body.get(index) or next(iter(reply.body.values()), {})
        properties = ((body or {}).get("mappings") or {}).get("properties") or {}
        missing = wanted - field_paths(properties)
        if missing:
            gaps[index] = len(missing)
    return gaps
