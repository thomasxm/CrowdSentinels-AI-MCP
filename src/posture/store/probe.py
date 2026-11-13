"""What is installed in Elasticsearch, compared with what posture needs (shared by setup and doctor).

The writer key can read templates and ILM policies (`monitor`, `read_ilm`) and check its own
privileges, so a probe needs no admin key: setup uses the admin key only to change things. Roles
can only be read with the admin key, so they are probed only when one is given.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.posture.config.models import ElasticsearchStoreConfig
from src.posture.errors import StoreError
from src.posture.store.assets import WRITER_INDEX, Asset, desired_assets, findings_pattern, installed_version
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


def asset_states(config: ElasticsearchStoreConfig, client: EsClient, *, roles: bool) -> tuple[AssetState, ...]:
    states = []
    for asset in desired_assets(config):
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


def writer_privileges(config: ElasticsearchStoreConfig, client: EsClient) -> list[str]:
    """Index privileges the key lacks on `<prefix>-*` (empty: it can write findings)."""
    body = {"index": [{"names": [findings_pattern(config)], "privileges": list(WRITER_INDEX)}]}
    reply = client.request("POST", "/_security/user/_has_privileges", body)
    if not reply.ok:
        raise StoreError(f"cannot check the writer key's privileges: {reply.reason()}")
    granted = reply.body.get("index", {}).get(findings_pattern(config), {}) if isinstance(reply.body, dict) else {}
    return [privilege for privilege in WRITER_INDEX if granted.get(privilege) is not True]
