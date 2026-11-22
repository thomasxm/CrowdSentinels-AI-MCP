"""Step 12: Elasticsearch templates, ILM policy and roles for posture's data streams.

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
from typing import Any

from src.posture.config.models import ElasticsearchStoreConfig
from src.posture.errors import StoreError
from src.posture.ledger import append_entry
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.steps.config import planned_config
from src.posture.store.assets import (
    ADMIN_PRIVILEGES,
    Asset,
    desired_assets,
    findings_pattern,
    mapping_propagation,
    writer_role,
    writer_role_name,
)
from src.posture.store.client import EsClient, path, read_api_key
from src.posture.store.probe import (
    AssetState,
    asset_states,
    check_cluster,
    mapping_gaps,
    write_indices,
    writer_privileges,
)

MANUAL_FILE = "elasticsearch-assets.json"


def _manual_path(ctx: SetupContext) -> Path:
    return ctx.home.state_dir / "manual" / MANUAL_FILE


def _manual_body(
    config: ElasticsearchStoreConfig, assets: list[Asset], tenant: str, propagate: bool = False,
    indices: list[str] | None = None,
) -> bytes:  # fmt: skip
    requests: list[dict[str, Any]] = [{"method": "PUT", "path": path(*a.api_path), "body": a.body} for a in assets]
    if propagate or any(a.kind == "component_template" for a in assets):
        requests += [{"method": m, "path": p, "body": b} for m, p, b in mapping_propagation(config, indices or [])]
    content = {
        "about": "Run these requests with an Elasticsearch admin key "
        f"({ADMIN_PRIVILEGES.replace('<prefix>', config.index_prefix)}), in order, then re-run "
        "`crowdsentinel posture setup`. An _update_by_query runs in the background: check it with "
        "GET _tasks/<task id from its reply>.",
        "requests": requests,
        "writer_api_key": {
            "about": "Run as an Elasticsearch user with manage_api_key (Kibana Dev Tools, or curl -u): "
            "Elasticsearch refuses to create a key with privileges from another API key. Save the "
            "response's `encoded` value, alone, in the writer key file (chmod 600).",
            "method": "POST",
            "path": "/_security/api_key",
            "body": {
                "name": writer_role_name(config, tenant),
                "role_descriptors": {"writer": writer_role(config, tenant)},
            },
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
        self, config: ElasticsearchStoreConfig, writer: str | None, admin: str | None, tenant: str
    ) -> tuple[list[AssetState], list[str] | None, dict[str, int], list[str]]:
        """Stale assets (roles only with the admin key), what the writer key lacks (None without a
        writer key), and the findings indices missing fields of the current mapping."""
        probe = EsClient.from_config(config, writer or admin or "")
        check_cluster(probe)
        states = list(asset_states(config, probe, roles=False, tenant=tenant))
        if admin is not None:
            admin_client = EsClient.from_config(config, admin)
            states += [
                s for s in asset_states(config, admin_client, roles=True, tenant=tenant) if s.asset.kind == "role"
            ]
        missing = writer_privileges(config, probe, tenant) if writer is not None else None
        indices = write_indices(config, probe)
        return [s for s in states if not s.current], missing, mapping_gaps(config, probe), indices

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        config = self._config(ctx)
        writer, admin = self._keys(ctx, config)
        if writer is None and admin is None:
            return self._manual(
                ctx, config, list(desired_assets(config, planned_config(ctx).tenant)), writer_missing=True
            )
        try:
            stale, missing, gaps, indices = self._states(config, writer, admin, planned_config(ctx).tenant)
        except StoreError as exc:
            raise StepError(str(exc)) from exc
        changes: list[Change] = []
        if admin is not None:
            changes += [
                Change("put", f"{s.asset.kind} {s.asset.name}", f"{s.installed or 'absent'} -> {s.asset.version}")
                for s in stale
            ]
        component_stale = any(s.asset.kind == "component_template" for s in stale)
        if gaps and not component_stale and admin is not None:  # e.g. a propagation that did not finish
            detail = f"{len(gaps)} backing index(es) lack fields of the current mapping"
            changes.append(Change("propagate_mapping", findings_pattern(config), detail))
        if (admin is None and (stale or gaps)) or writer is None:
            to_run = [s.asset for s in stale] if admin is None else []
            changes += self._manual(ctx, config, to_run, writer is None, propagate=bool(gaps), indices=indices)
        if missing:
            detail = f"the writer key lacks {', '.join(missing)} on {findings_pattern(config)}: recreate it ({_manual_path(ctx)})"
            changes.append(Change("writer_privileges", str(config.api_key_file), detail, manual=True))
        return tuple(changes)

    def _manual(
        self,
        ctx: SetupContext,
        config: ElasticsearchStoreConfig,
        assets: list[Asset],
        writer_missing: bool,
        propagate: bool = False,
        indices: list[str] | None = None,
    ) -> tuple[Change, ...]:
        """The requests only an admin can run, written out (setup-owned), as manual actions."""
        target = _manual_path(ctx)
        content = _manual_body(config, assets, planned_config(ctx).tenant, propagate, indices)
        changes = []
        if read_regular(target) != content:
            changes.append(Change("write_manual", str(target), "requests for an admin", payload=content))
        if assets or propagate:
            names = ", ".join([a.name for a in assets] + (["existing findings mappings"] if propagate else []))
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
        wanted = {f"{a.kind} {a.name}": a for a in desired_assets(config, planned_config(ctx).tenant)}
        puts = [wanted[c.target] for c in changes if c.action == "put"]
        propagate = any(a.kind == "component_template" for a in puts) or any(
            c.action == "propagate_mapping" for c in changes
        )
        if puts or propagate:
            _, admin = self._keys(ctx, config)
            client = EsClient.from_config(config, admin or "")
            for asset in puts:  # catalogue order: ILM policy, then templates, then roles
                reply = client.request("PUT", path(*asset.api_path), asset.body)
                if not reply.ok:
                    raise StepError(f"PUT {asset.kind} {asset.name}: {reply.reason()}")
            if propagate:
                self._propagate(ctx, config, client)
        for change in changes:
            if change.action == "write_manual" and change.payload is not None:
                atomic_write(Path(change.target), change.payload)

    def _propagate(self, ctx: SetupContext, config: ElasticsearchStoreConfig, client: EsClient) -> None:
        """New fields onto the write indices, then their documents re-indexed (in the background;
        the task id goes to the ledger, so a failed re-index can be found and re-run)."""
        indices = write_indices(config, client)
        task = None
        for method, target, body in mapping_propagation(config, indices):
            reply = client.request(method, target, body)
            if not reply.ok:
                raise StepError(f"{method} {target.split('?')[0]}: {reply.reason()}")
            task = reply.body.get("task") if isinstance(reply.body, dict) else task
        append_entry(
            ctx.home.ledger_file,
            actor=ctx.actor,
            action="es_mapping_propagated",
            subject=findings_pattern(config),
            detail={"write_indices": indices, "reindex_task": task},
        )

    def describe(self, ctx: SetupContext) -> str:
        config = self._config(ctx)
        return f"{config.index_prefix}-findings-* data streams: ILM policy, templates and roles at posture's version"
