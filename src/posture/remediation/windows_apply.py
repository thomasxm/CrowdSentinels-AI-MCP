"""Applying a `windows` plan (src/posture/remediation/windows_plan.py): one batch's playbook inputs,
and each host's result from what remediate_windows_apply.yml reported.

Before a batch runs, every update file is checked again on the controller against the plan
(the SHA-1 in its name and the plan's SHA-256): a file changed since the plan was approved stops
the apply. The host checks the copy again (SHA-256, a valid Microsoft signature) before installing.
The host restarts only when the approved plan allowed it and the configuration still does.
"""

from __future__ import annotations

import json
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.service import PostureError, ServiceContext

PLAYBOOK = "remediate_windows_apply.yml"
APPLY_TIMEOUT = 3600  # a cumulative update installs in tens of minutes; a restart waits as long
# a copy of hundreds of MB, then DISM, report nothing for a long time: the run's own limits
RUN_TIMEOUTS = (4 * 3600, APPLY_TIMEOUT + 600)  # (whole run, silence)


def batch(ctx: ServiceContext, plan: dict[str, Any], entries: list[dict[str, Any]]) -> tuple[str, dict, dict]:
    """(playbook, extravars, input files) for one batch: the files re-checked, the restart decided."""
    from src.posture.remediation.windows_plan import _checked_file, updates_dir

    folder = updates_dir(ctx)
    reboot = (
        bool((plan.get("policy") or {}).get("reboot"))
        and load_posture_config(ctx.home).config.remediation.windows_reboot
    )
    inputs, updates = {}, {}
    for entry in entries:
        checked = _checked_file(folder / str(entry["file"]))
        if checked is None or checked["sha256"] != entry["sha256"]:
            raise PostureError(f"{entry['name']}: {entry['file']} is not the file the plan was approved with: re-plan")
        inputs[entry["file"]] = folder / str(entry["file"])
        updates[entry["name"]] = {"kb": entry["kb"], "file": entry["file"], "sha256": entry["sha256"], "reboot": reboot}
    extravars = {"posture_remediate_windows": updates, "posture_remediate_timeout": APPLY_TIMEOUT}
    return PLAYBOOK, extravars, inputs


def _json(outputs: dict[str, Any], name: str) -> dict[str, Any]:
    try:
        value = json.loads(str((outputs.get(name) or {}).get("stdout") or ""))
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _said(outputs: dict[str, Any], name: str) -> str:
    out = outputs.get(name) or {}
    text = str(out.get("msg") or out.get("stderr") or "")
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:300]


def result(entry: dict[str, Any], outputs: dict[str, Any], run_status: str) -> dict[str, Any]:
    """applied (at the planned update revision; or installed with a restart still required),
    untouched (stopped before the install), failed, or unknown."""
    base = {"host": entry["name"], "kb": entry["kb"], "reboot": "unknown"}
    for name, why in (("workdir", "the patch identity could not start (no elevated token?)"),
                      ("copy", "the update file could not be copied"),
                      ("verify", "the copy on the host failed its SHA-256 or Microsoft signature check")):  # fmt: skip
        step = outputs.get(name)
        if step is None or step.get("failed"):
            if step is None and name != "workdir" and outputs.get("workdir") is None:
                break
            reason = f"{why}: {_said(outputs, name)}" if step else f"{why} (run: {run_status})"
            return {**base, "status": "untouched", "reasons": [reason]}
    install = outputs.get("install")
    if install is None:
        reason = f"the run ended ({run_status}) before posture saw the install result: the host may have changed"
        return {**base, "status": "unknown", "reasons": [reason]}
    if install.get("failed"):
        return {**base, "status": "failed", "reasons": [f"the install failed: {_said(outputs, 'install')}"]}
    installed = _json(outputs, "install")
    restart_needed = bool(installed.get("restart_needed"))
    if installed.get("failure"):  # some packages went in before one failed: the host changed
        went_in = ", ".join(str(p) for p in installed.get("packages") or []) or "none"
        failure = " ".join("".join(c if c.isprintable() else " " for c in str(installed["failure"])).split())[:300]
        return {**base, "status": "failed", "reboot": "required" if restart_needed else "unknown",
                "reasons": [f"installed {went_in}, then: {failure}"]}  # fmt: skip
    rebooted = bool(outputs.get("reboot")) and not outputs["reboot"].get("skipped")
    after = _json(outputs, "after")
    if rebooted and outputs["reboot"].get("failed"):  # installed; whether the host came back is not known
        return {**base, "status": "unknown", "reasons": [f"the restart did not complete: {_said(outputs, 'reboot')}"]}
    if restart_needed and not rebooted:
        return {**base, "status": "applied", "reboot": "required", "ubr_after": after.get("ubr"),
                "reasons": ["installed; it takes effect after a restart (remediation.windows_reboot is off)"]}  # fmt: skip
    ubr = after.get("ubr")
    if not isinstance(ubr, int) or ubr < int(entry["target_ubr"]):
        return {**base, "status": "failed", "ubr_after": ubr,
                "reasons": [f"the host reports update revision {ubr}, not {entry['target_ubr']} or later"]}  # fmt: skip
    return {**base, "status": "applied", "reboot": "done" if rebooted else "none", "ubr_after": ubr, "reasons": []}
