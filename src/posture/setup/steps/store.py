"""Step 12 (plan §17.6): Elasticsearch templates, ILM policy and roles for posture's data streams.

Probes use the writer key (it can read templates and ILM policies and check its own privileges),
so a re-run converges without the admin key. The admin key, named only in the answers file, is
used to change things and to read roles; it is never copied or written anywhere. Without it,
whatever is out of date goes to `state/manual/elasticsearch-assets.json` as the exact requests to
run, and the step reports a manual action.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from src.posture.config.models import ElasticsearchStoreConfig
from src.posture.errors import StoreError
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.steps.config import planned_config
from src.posture.store.assets import Asset, desired_assets, findings_pattern, writer_role
from src.posture.store.client import EsClient, path, read_api_key
from src.posture.store.probe import AssetState, asset_states, check_cluster, writer_privileges

MANUAL_FILE = "elasticsearch-assets.json"


def _manual_path(ctx: SetupContext) -> Path:
    return ctx.home.state_dir / "manual" / MANUAL_FILE


def _manual_body(config: ElasticsearchStoreConfig, assets: list[Asset]) -> bytes:
    requests = [{"method": "PUT", "path": path(*a.api_path), "body": a.body} for a in assets]
    content = {
        "about": "Run these requests with an Elasticsearch admin key (ILM, index templates, security), "
        "in order, then re-run `crowdsentinel posture setup`.",
        "requests": requests,
        "writer_api_key": {
            "about": "Run as an Elasticsearch user with manage_api_key (Kibana Dev Tools, or curl -u): "
            "Elasticsearch refuses to create a key with privileges from another API key. Save the "
            "response's `encoded` value, alone, in the writer key file (chmod 600).",
            "method": "POST",
            "path": "/_security/api_key",
            "body": {"name": f"{config.index_prefix}-writer", "role_descriptors": {"writer": writer_role(config)}},
        },
    }
    return json.dumps(content, indent=2).encode() + b"\n"


class StoreStep(Step):
    id = "store"
    requires = ("dirs", "config")

    def _config(self, ctx: SetupContext) -> ElasticsearchStoreConfig:
        return planned_config(ctx).stores.elasticsearch

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if not self._config(ctx).enabled:
            return "disabled: findings stay in the local store (posture.store.enabled turns it on)"
        return None

    def _keys(self, ctx: SetupContext, config: ElasticsearchStoreConfig) -> tuple[str | None, str | None]:
        """(writer, admin) encoded keys, None where not given. A key file that exists but is
        unsafe or malformed is an error, never ignored."""
        writer_file = Path(config.api_key_file or "").expanduser()
        admin_file = ctx.settings.store_admin_key_file
        try:
            writer = read_api_key(writer_file) if os.path.lexists(writer_file) else None  # unreadable is an error
            admin = read_api_key(admin_file) if admin_file is not None else None
        except StoreError as exc:
            raise StepError(str(exc)) from exc
        return writer, admin

    def _states(
        self, config: ElasticsearchStoreConfig, writer: str | None, admin: str | None
    ) -> tuple[list[AssetState], list[str] | None]:
        """Stale assets (roles only with the admin key), and what the writer key lacks (None
        without a writer key)."""
        probe = EsClient.from_config(config, writer or admin or "")
        check_cluster(probe)
        states = list(asset_states(config, probe, roles=False))
        if admin is not None:
            admin_client = EsClient.from_config(config, admin)
            states += [s for s in asset_states(config, admin_client, roles=True) if s.asset.kind == "role"]
        missing = writer_privileges(config, probe) if writer is not None else None
        return [s for s in states if not s.current], missing

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        config = self._config(ctx)
        writer, admin = self._keys(ctx, config)
        if writer is None and admin is None:
            return self._manual(ctx, config, list(desired_assets(config)), writer_missing=True)
        try:
            stale, missing = self._states(config, writer, admin)
        except StoreError as exc:
            raise StepError(str(exc)) from exc
        changes: list[Change] = []
        if admin is not None:
            changes += [
                Change("put", f"{s.asset.kind} {s.asset.name}", f"{s.installed or 'absent'} -> {s.asset.version}")
                for s in stale
            ]
        if (admin is None and stale) or writer is None:
            changes += self._manual(ctx, config, [s.asset for s in stale] if admin is None else [], writer is None)
        if missing:
            detail = f"the writer key lacks {', '.join(missing)} on {findings_pattern(config)}: recreate it ({_manual_path(ctx)})"
            changes.append(Change("writer_privileges", str(config.api_key_file), detail, manual=True))
        return tuple(changes)

    def _manual(
        self, ctx: SetupContext, config: ElasticsearchStoreConfig, assets: list[Asset], writer_missing: bool
    ) -> tuple[Change, ...]:
        """The requests only an admin can run, written out (setup-owned), as manual actions."""
        target = _manual_path(ctx)
        content = _manual_body(config, assets)
        changes = []
        if read_regular(target) != content:
            changes.append(Change("write_manual", str(target), "requests for an admin", payload=content))
        if assets:
            names = ", ".join(a.name for a in assets)
            detail = f"run the requests in {target.name} with an admin key ({names}), or set posture.store.admin_api_key_file"
            changes.append(Change("apply_manual", str(target), detail, manual=True))
        if writer_missing:
            detail = (
                f"create the writer API key as an Elasticsearch user ({target.name}: writer_api_key) "
                f"and save its encoded value 0600 as {config.api_key_file}"
            )
            changes.append(Change("create_writer_key", str(config.api_key_file), detail, manual=True))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        config = self._config(ctx)
        wanted = {f"{a.kind} {a.name}": a for a in desired_assets(config)}
        puts = [wanted[c.target] for c in changes if c.action == "put"]
        if puts:
            _, admin = self._keys(ctx, config)
            client = EsClient.from_config(config, admin or "")
            for asset in puts:  # catalogue order: ILM policy, then templates, then roles
                reply = client.request("PUT", path(*asset.api_path), asset.body)
                if not reply.ok:
                    raise StepError(f"PUT {asset.kind} {asset.name}: {reply.reason()}")
        for change in changes:
            if change.action == "write_manual" and change.payload is not None:
                atomic_write(Path(change.target), change.payload)

    def describe(self, ctx: SetupContext) -> str:
        config = self._config(ctx)
        return f"{config.index_prefix}-findings-* data streams: ILM policy, templates and roles at posture's version"
