"""`posture executor sync|status`: what a Semaphore project needs before posture runs on it
(src/posture/executors/semaphore.py), created or brought back by name, idempotently:

- `posture-none`, a key of type none (the repository is a local path, it needs no credential);
- `posture`, a repository at executor.semaphore.repository_path, where Semaphore sees posture's
  ansible/ directory;
- `posture`, an environment that selects ansible.posix.jsonl (one JSON event per output line);
- `posture-placeholder`, an empty inventory (a template must name one; every run brings its own);
- `posture <playbook>`, one template per supported playbook, allowing a task to override only the
  inventory and the limit.

The SSH key (executor.semaphore.ssh_key) is the organisation's: posture never creates or reads it.
"""

from __future__ import annotations

import json
from typing import Any

from src.posture.executors.semaphore import (
    NONE_KEY,
    RESULT_CALLBACK,
    SUPPORTED,
    TEMPLATE_PREFIX,
    Client,
    SemaphoreError,
    by_name,
    client,
)

REPOSITORY, ENVIRONMENT, PLACEHOLDER = "posture", "posture", "posture-placeholder"
RUN_INVENTORY_PREFIX = "posture-run-"


def _wanted(settings: Any, project: int, ids: dict[str, int]) -> list[tuple[str, str, dict[str, Any]]]:
    """(endpoint, name, body) for every object posture owns, in creation order."""
    found = [
        ("repositories", REPOSITORY, {"name": REPOSITORY, "project_id": project, "git_url": settings.repository_path,
                                      "git_branch": "", "ssh_key_id": ids["none"], "monorepo": False}),
        ("environment", ENVIRONMENT, {"name": ENVIRONMENT, "project_id": project, "json": "{}",
                                      "env": json.dumps({"ANSIBLE_STDOUT_CALLBACK": RESULT_CALLBACK}), "secrets": [],
                                      "password": "", "sync_enabled": False}),
        ("inventory", PLACEHOLDER, {"name": PLACEHOLDER, "project_id": project, "type": "static-yaml",
                                    "inventory": json.dumps({"all": {"hosts": {}}}), "ssh_key_id": ids["ssh"],
                                    "become_key_id": ids["none"]}),
    ]  # fmt: skip
    return found


def _template(project: int, playbook: str, ids: dict[str, int]) -> dict[str, Any]:
    return {"name": TEMPLATE_PREFIX + playbook, "project_id": project, "playbook": f"playbooks/{playbook}",
            "inventory_id": ids["inventory"], "repository_id": ids["repositories"], "environment_id": ids["environment"],
            "app": "ansible", "type": "", "arguments": "[]", "allow_override_args_in_task": False,
            "task_params": {"allow_override_inventory": True, "allow_override_limit": True},
            # unset, as null: Semaphore refuses an empty working_directory; runner_tag unset = no
            # project runner chosen for posture's runs
            "survey_vars": [], "vaults": [], "git_branch": "", "working_directory": None, "autorun": False,
            "build_template_id": None, "start_version": "", "runner_tag": None, "executor_image": None,
            "environment_ids": [ids["environment"]]}  # fmt: skip  # v2.20: this list wins over environment_id


def _ensure(api: Client, project: int, kind: str, name: str, body: dict[str, Any], changes: list[str],
            check: bool) -> int:  # fmt: skip
    """The id of `kind` `name`, created or brought back to `body` (see _drifted)."""
    existing = [item for item in api.call("GET", f"/project/{project}/{kind}") or [] if item.get("name") == name]
    if len(existing) > 1:
        raise SemaphoreError(
            f"Semaphore project {project} has {len(existing)} {kind} named {name!r}: remove all but one"
        )
    if not existing:
        changes.append(f"create {kind} {name!r}")
        if check:
            return -1
        created = api.call("POST", f"/project/{project}/{kind}", body)
        return int(created["id"]) if isinstance(created, dict) and "id" in created else _id_of(api, project, kind, name)
    current = _full(api, project, kind, existing[0])
    if _drifted(current, body, kind):
        changes.append(f"update {kind} {name!r}")
        if not check:
            api.call("PUT", f"/project/{project}/{kind}/{current['id']}", _repair(current, body))
    return int(current["id"])


def _full(api: Client, project: int, kind: str, item: dict[str, Any]) -> dict[str, Any]:
    """The object as its own GET returns it: a list leaves out a template's vaults and an
    environment's secrets, which change what a run executes."""
    if kind == "keys":
        return item
    return {**item, **(api.call("GET", f"/project/{project}/{kind}/{item['id']}") or {})}


# what an object's GET may carry that posture does not set and that changes no run
IGNORED = frozenset({"id", "name", "project_id", "permissions", "tasks", "last_task", "description", "view_id",
                     "created"})  # fmt: skip


def _unset(value: Any) -> bool:
    return value in (None, "", [], {}, False, 0)


def _drifted(current: dict[str, Any], body: dict[str, Any], kind: str = "") -> list[str]:
    """Each field that is not what posture set: one posture sets that differs, or any other field
    (one Semaphore adds in a later release included) that is set at all. A key is judged by the
    fields posture sets only: its listing carries empty credential forms (ssh, login_password)."""
    differ = [field for field in body if _differs(current.get(field), body[field])]
    if kind == "keys":
        return differ
    return differ + [f for f, v in current.items() if f not in body and f not in IGNORED and not _unset(v)]


def _repair(current: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
    """The PUT that brings `current` back to `body`: fields posture does not set are cleared, and
    an environment's secrets are deleted one by one."""
    stray = {f: None for f in _drifted(current, body) if f not in body}
    fixed = {**current, **stray, **body, "id": current["id"]}
    if current.get("secrets"):
        fixed["secrets"] = [{"id": s["id"], "name": s.get("name"), "type": s.get("type"), "operation": "delete"}
                            for s in current["secrets"] if isinstance(s, dict) and "id" in s]  # fmt: skip
    return fixed


def _differs(current: Any, wanted: Any) -> bool:
    if isinstance(wanted, bool):  # Semaphore leaves a false flag out (null)
        return bool(current) != wanted
    if wanted in ("", None):  # unset: Semaphore reports "", null, or leaves it out
        return bool(current)
    if isinstance(wanted, list) and not wanted:  # an empty list, or left out
        return bool(current)
    if isinstance(wanted, dict):  # exactly these keys set: an extra override is drift too
        present = {k: v for k, v in (current or {}).items() if v} if isinstance(current, dict) else None
        return present != {k: v for k, v in wanted.items() if v}
    return current != wanted


def drift(api: Client, settings: Any, template: dict[str, Any]) -> list[str]:
    """What differs, now, from what posture's sync leaves for this template's run: the template
    itself, and the repository, environment and keys it uses. Checked before every run."""
    project = settings.project_id
    ids = {"ssh": _id_of(api, project, "keys", settings.ssh_key), "none": _id_of(api, project, "keys", NONE_KEY)}
    kinds = {
        settings.ssh_key: "ssh",
        NONE_KEY: "none",
        **({settings.become_key: "login_password"} if settings.become_key else {}),
    }
    keys = {k["name"]: k for k in api.call("GET", f"/project/{project}/keys") or [] if k.get("name") in kinds}
    wrong = [
        f"key {name!r} is {keys.get(name, {}).get('type')!r}, not {kind!r}"
        for name, kind in kinds.items()
        if keys.get(name, {}).get("type") != kind
    ]  # its secret is write-only: its type is what can be checked
    if wrong:
        return wrong
    for kind, name, _body in _wanted(settings, project, {**ids, "inventory": 0}):
        ids[kind] = _id_of(api, project, kind, name)
    found = []
    for kind, name, body in _wanted(settings, project, ids):
        current = _full(api, project, kind, by_name(api, project, kind, name))
        found += [f"{kind} {name!r} {f}" for f in _drifted(current, body)]
    template = _full(api, project, "templates", template)
    wanted = _template(project, str(template.get("name", ""))[len(TEMPLATE_PREFIX) :], ids)
    return found + [f"template {template.get('name')!r} {f}" for f in _drifted(template, wanted)]


def _id_of(api: Client, project: int, kind: str, name: str) -> int:
    return int(by_name(api, project, kind, name)["id"])


def sync(settings: Any, check: bool = False) -> dict[str, Any]:
    """Create or bring back everything posture needs in the project; `check`: only say what would change."""
    api, project = client(settings), settings.project_id
    api.call("GET", f"/project/{project}")  # reachable, and the token may see the project
    changes: list[str] = []
    ids = {"ssh": _id_of(api, project, "keys", settings.ssh_key)}  # the organisation's key: never created here
    ids["none"] = _ensure(api, project, "keys", NONE_KEY, {"name": NONE_KEY, "type": "none", "project_id": project},
                          changes, check)  # fmt: skip
    for kind, name, body in _wanted(settings, project, ids):
        ids[kind] = _ensure(api, project, kind, name, body, changes, check)
    for playbook in sorted(SUPPORTED):
        _ensure(
            api, project, "templates", TEMPLATE_PREFIX + playbook, _template(project, playbook, ids), changes, check
        )
    leftovers = sorted(item["name"] for item in api.call("GET", f"/project/{project}/inventory") or []
                       if str(item.get("name", "")).startswith(RUN_INVENTORY_PREFIX))  # fmt: skip
    return {"url": settings.url, "project_id": project, "check": check, "changes": changes,
            "in_sync": not changes, "templates": len(SUPPORTED), "leftover_run_inventories": leftovers}  # fmt: skip


def status(settings: Any) -> dict[str, Any]:
    """Read-only: is the project ready (the key there, posture's objects as sync leaves them)?"""
    return sync(settings, check=True)


def run_inventory_drift(api: Client, project: int, inventory_id: int, body: dict[str, Any]) -> list[str]:
    """What differs in a run's own inventory from what posture wrote (checked just before its task)."""
    current = _full(api, project, "inventory", {"id": inventory_id})
    return [f"run inventory {f}" for f in _drifted(current, body)]
