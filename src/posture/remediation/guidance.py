"""`posture remediate guidance` (MCP `posture_fix_guidance`): for every finding, the fix. Per finding:
- `change`: what to change, in plain words;
- `commands`: the exact commands a person runs on the host (values from the finding quoted);
- `plan`: when posture makes the change itself, the plan that does it (`cli`, and the MCP call:
  plan, a person approves, apply, verify, and roll back where the plan keeps an undo), else None
  and `why_by_hand`.

Nothing here contacts a host or changes anything. Which change fixes which finding is decided by
the same code the plans use (src/posture/remediation/linux_fixes.py for posture's own Linux
checks), so the guidance and the plan never disagree. Text a tool or a host wrote (titles, a tool's
advice) stays under `untrusted`; a command is never built from it.
"""

from __future__ import annotations

import shlex
from typing import Any

from src.posture.remediation import guidance_linux, guidance_tools, linux_fixes
from src.posture.remediation.host_fix import own
from src.posture.service import FindingsError, ServiceContext, findings_query, findings_show, make_filters

MAX_ITEMS = 500
NOTE = ("Each item: the change, the commands to run on the host as root or an administrator (values "
        "quoted), and the posture plan that makes it when there is one (a person approves every plan).")  # fmt: skip
WINDOWS_SCANNERS = ("windows-autostart", "windows-autostart-admin", "hardeningkitty", "hardeningkitty-admin", "msrc")


def _scanners(finding: dict[str, Any]) -> list[str]:
    return [str(s.get("scanner") or "") for s in (finding.get("posture") or {}).get("sources") or []]


def _plan(finding: dict[str, Any], layer: str) -> dict[str, Any]:
    host = str((finding.get("host") or {}).get("name") or (finding.get("host") or {}).get("id") or "")
    fingerprint = finding["posture"]["fingerprint"]
    selector = f"host:{host}"
    return {"layer": layer,
            "cli": f"crowdsentinel posture remediate plan {shlex.quote(selector)} --layer {layer} --finding {fingerprint[:16]}",
            "mcp": {"tool": "remediate_plan", "arguments": {"selector": selector, "layer": layer,
                                                            "fingerprints": [fingerprint[:16]]}}}  # fmt: skip


def advise(finding: dict[str, Any], checks: dict | None = None) -> dict[str, Any]:
    """One finding's fix (see the module's docstring); `checks`: the Windows baseline's checks."""
    item = _base(finding)
    change, commands, layer, why = _route(finding, checks)
    untrusted = {k: v for k, v in ((finding.get("posture") or {}).get("untrusted") or {}).items()
                 if k in ("title", "advice")}  # fmt: skip
    reference = (finding.get("rule") or {}).get("reference") or (finding.get("vulnerability") or {}).get("reference")
    return {**item, "change": change, "commands": commands, "plan": _plan(finding, layer) if layer else None,
            "why_by_hand": None if layer else (why or "posture has no plan for it: run the commands"),
            **({"reference": reference} if reference else {}), **({"untrusted": untrusted} if untrusted else {})}  # fmt: skip


def _base(finding: dict[str, Any]) -> dict[str, Any]:
    rule, vulnerability = finding.get("rule") or {}, finding.get("vulnerability") or {}
    package = finding.get("package") or {}
    return {"fingerprint": finding["posture"]["fingerprint"], "host": (finding.get("host") or {}).get("name")
            or (finding.get("host") or {}).get("id"), "issue": rule.get("id") or vulnerability.get("id"),
            "severity": rule.get("severity") or vulnerability.get("severity") or "unknown",
            "layer": finding["posture"].get("layer"), "state": finding["posture"].get("state"),
            "target": package.get("path") or package.get("name")}  # fmt: skip


def _route(finding: dict[str, Any], checks: dict | None = None) -> tuple[str, list[str], str | None, str | None]:
    scanners, rule = _scanners(finding), str((finding.get("rule") or {}).get("id") or "")
    if finding.get("vulnerability"):
        return guidance_tools.os_package(finding)
    if any(s.startswith(("windows-autostart", "hardeningkitty")) for s in scanners):
        return _windows(finding, checks)
    if "pfsense" in scanners:
        return _pfsense(finding)
    if finding["posture"].get("layer") == "active_directory":
        return _ad(finding)
    if own(finding) and not any(s in ("nmap", "nmap-discovery") for s in scanners):
        action, why = linux_fixes.action(finding, picked=True)
        if action is not None:
            change, commands = guidance_linux.commands(action)
            return change, commands, "integrity", None
        if why:
            return "Fix it by hand.", [], None, why
    for scanner in scanners:
        found = guidance_tools.rule(finding, scanner)
        if found is not None:
            return found
    triage = _triage_guidance(finding, rule)
    if triage is not None:
        return triage
    return (
        "Follow the reporting tool's advice (below, untrusted text).",
        [],
        None,
        "posture has no fix of its own for it",
    )


def _triage_guidance(finding: dict[str, Any], rule: str) -> tuple[str, list[str], str | None, str | None] | None:
    """Guidance-only Linux triage findings posture does not auto-fix (it names the exact command)."""
    if rule == "triage.extra_authorized_key":
        where = (finding.get("package") or {}).get("path") or "the non-default AuthorizedKeysFile location"
        return ("Remove the key from the non-default location sshd reads authorized keys from (confirm "
                "it is meant to be there first; this is not the account's own ~/.ssh/authorized_keys).",
                [f"grep -n . {shlex.quote(where)}    # then delete the key line"], None,
                "sshd reads keys from this extra location as well as the default one")  # fmt: skip
    if rule == "triage.anonymous_writable_service":
        module = str((finding.get("package") or {}).get("name") or "").split(":", 1)[-1]
        return ("Require authentication for the share, or make it read only: in rsyncd.conf set "
                f"`read only = yes` for [{module}], or add `auth users` and a `secrets file`.",
                ["grep -n . /etc/rsyncd.conf", "# then set read only = yes, or add auth users + secrets file"],
                None, "the rsync module takes writes with no authentication")  # fmt: skip
    if rule == "triage.update_held":
        pkg = str((finding.get("package") or {}).get("name") or "")
        return ("Release the hold so updates, including security fixes, install again (review which "
                "upgrades it lets in first).",
                [f"apt-mark unhold -- {shlex.quote(pkg)}", "apt-get update"], None,
                "the package is on hold; unholding lets it upgrade")  # fmt: skip
    if rule == "triage.update_pinned":
        pkg = str((finding.get("package") or {}).get("name") or "")
        return ("Remove the apt preference pinning this package to one version (review why it was "
                "pinned first), then update.",
                [f"grep -rl {shlex.quote('Package: ' + pkg)} /etc/apt/preferences /etc/apt/preferences.d 2>/dev/null",
                 "# edit or delete the pin stanza, then: apt-get update"], None,
                "an apt preferences pin (priority >= 1000) freezes it below newer versions")  # fmt: skip
    if rule == "triage.weak_password_hash":
        account = str((finding.get("package") or {}).get("name") or "")
        return ("Expire the password so the account must set a new one (a strong hash) at next login: "
                "posture never chooses a password.",
                [f"chage -d 0 -- {shlex.quote(account)}"], None,
                "posture does not set passwords; it expires the weak one so the account resets it")  # fmt: skip
    if rule.startswith("triage.") or rule.startswith("persistence."):
        return ("Review it: this is inventory (who may log in, what listens), changed only if it is not wanted.",
                [], None, "inventory, not a weakness by itself")  # fmt: skip
    return None


def _windows(finding: dict[str, Any], checks: dict | None) -> tuple[str, list[str], str | None, str | None]:
    from src.posture.remediation import guidance_windows

    return guidance_windows.route(finding, checks)


def _baseline(ctx: ServiceContext, findings: list[dict[str, Any]]) -> dict | None:
    """The Windows baseline's checks, when a finding needs them (None when the pack is not here)."""
    if not any(str((f.get("rule") or {}).get("id") or "").startswith("hardeningkitty.") for f in findings):
        return None
    from src.posture.remediation.win_baseline import _checks
    from src.posture.service import PostureError

    try:
        return _checks(ctx)
    except (PostureError, OSError, ValueError):
        return None


def _pfsense(finding: dict[str, Any]) -> tuple[str, list[str], str | None, str | None]:
    from src.posture.remediation import guidance_pfsense

    return guidance_pfsense.route(finding)


def _ad(finding: dict[str, Any]) -> tuple[str, list[str], str | None, str | None]:
    from src.posture.remediation.ad_guidance import _own_item
    from src.posture.remediation.ad_guidance_imported import item as imported

    found = _own_item(finding) or imported(finding)
    if not found:
        return "Follow the reporting tool's advice (below, untrusted text).", [], None, "no AD guidance for this rule"
    command = found.get("example_command")
    return (found["change"], [command] if command else [], None,
            "posture never writes to the directory: an administrator reviews and runs it")  # fmt: skip


def guidance(
    ctx: ServiceContext,
    *,
    hosts: tuple[str, ...] = (),
    layers: tuple[str, ...] = (),
    severities: tuple[str, ...] = (),
    fingerprints: tuple[str, ...] = (),
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """The fix for each active finding these filters select, most severe first (or for exactly
    these fingerprints, at least 8 characters each)."""
    if fingerprints:
        found = []
        for prefix in fingerprints[:MAX_ITEMS]:
            try:
                found.append(findings_show(ctx, prefix))
            except FindingsError as exc:
                raise FindingsError(f"{prefix}: {exc}") from exc
        checks = _baseline(ctx, found)
        items = [advise(f, checks) for f in found]
        return {"total": len(items), "returned": len(items), "offset": 0, "items": items, "note": NOTE}
    limit = max(1, min(limit, MAX_ITEMS))
    result = findings_query(ctx, make_filters(hosts=hosts, layers=layers, severities=severities, limit=limit,
                                              offset=max(0, offset)))  # fmt: skip
    checks = _baseline(ctx, result["findings"])
    items = [advise(f, checks) for f in result["findings"]]
    return {"total": result["total"], "returned": len(items), "offset": result.get("offset", 0), "items": items,
            "note": NOTE}  # fmt: skip
