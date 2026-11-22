"""Target onboarding: make Linux hosts scannable and patchable, on the same
plan -> approval -> apply path as remediation. Setup prepares the controller only; this prepares
targets, and changes them, so nothing happens without a person's approval.

`posture onboard plan SELECTOR` connects as the organisation's own admin account
(`posture_onboard_user` / `posture_onboard_private_key_file` in the inventory, sudo -n), reads
what each host has (read-only, onboard_check.yml), and stores a plan of kind `onboard` with, per
host, the exact script that would run as root and what it changes:
- the scan and patch accounts (`onboarding.scan_user`, `patch_user`), created if missing, with no
  password (`*`: key logins only) and exactly one authorized key each (from
  `onboarding.scan_public_key_file` / `patch_public_key_file`, `restrict`; the patch key limited
  to `onboarding.patch_key_from` when set);
- benchmark content: the OpenSCAP scanner (`openscap-scanner`, from the host's own repositories)
  where it is missing, and posture's pinned SCAP Security Guide datastream for exactly the host's
  distribution and version, placed root-owned at /var/lib/crowdsentinel-ssg (its SHA-256, in the
  plan, checked on the host before it is installed);
- `/etc/sudoers.d/crowdsentinel-scan`: the scan account may run exactly the OpenSCAP evaluation
  posture runs (`oscap xccdf eval --progress --profile <profile> <datastream>`, for the configured
  profiles and the host's own and the placed SCAP Security Guide content), nothing else;
- `/etc/sudoers.d/crowdsentinel-patch`: the patch account may run anything as root without a
  password, because Ansible's privilege escalation needs it; its key is the guard;
- the organisation's SSH user CA (`onboarding.ssh_user_ca_file`, `TrustedUserCAKeys`), where the
  host's sshd includes sshd_config.d; `sshd -t` must accept it, or it is removed again.
Every sudoers file is checked with `visudo -cf` before it is installed. The plan is approved like
any (terminal, approver key, approval gate, change ticket), applied with `posture remediate
apply` (the onboard identity runs onboard_apply.yml, which checks the script's SHA-256), and
checked with `posture check-access` as the new scan account.
"""

from __future__ import annotations

import hashlib
import re
import shutil
from datetime import timedelta
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.errors import PostureError
from src.posture.inventory.models import Host
from src.posture.remediation import plans
from src.posture.remediation.planner import require_policy
from src.posture.service import ServiceContext, _recorded_run, _sha256, read_limited

CHECK_PLAYBOOK = "onboard_check.yml"
PROFILE_PREFIX = "xccdf_org.ssgproject.content_profile_"
PUBLIC_KEY = re.compile(
    r"(?P<type>ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
    r"sk-ecdsa-sha2-nistp256@openssh\.com) (?P<blob>[A-Za-z0-9+/]{40,}={0,2})(?: (?P<comment>[A-Za-z0-9@._+-]{1,100}))?"
)
DATASTREAM = re.compile(r"/usr/share/xml/scap/ssg/content/ssg-[a-z0-9.-]{1,40}-ds\.xml")
# its own folder, never the controller's home (/var/lib/crowdsentinel on a controller in system mode)
PLACED = re.compile(r"/var/lib/crowdsentinel-ssg/ssg-[a-z0-9]{1,40}-ds\.xml")
PLACED_DIR = "/var/lib/crowdsentinel-ssg"
PLATFORM = re.compile(r"[A-Za-z0-9]{1,40}\|[0-9]{0,8}\|[0-9.]{0,16}")
PYTHON_MIN = (3, 8)
SYSTEM_UID_MAX = 999  # existing accounts at or below this are system accounts: never taken over
NOBODY_UID = 65534
SCAN_SUDOERS, PATCH_SUDOERS = "/etc/sudoers.d/crowdsentinel-scan", "/etc/sudoers.d/crowdsentinel-patch"
CA_DROPIN, CA_FILE = "/etc/ssh/sshd_config.d/50-crowdsentinel-ca.conf", "/etc/ssh/crowdsentinel_user_ca.pub"


class OnboardingError(PostureError):
    pass


def public_key(path_text: str | None, what: str) -> str:
    """One OpenSSH public key line from a controller file, checked (it goes into a script as root)."""
    if not path_text:
        raise OnboardingError(f"onboarding.{what} is not set: the public key posture installs")
    try:
        text = read_limited(Path(path_text).expanduser()).decode("ascii").strip()
    except (UnicodeDecodeError, PostureError, OSError) as exc:
        raise OnboardingError(f"onboarding.{what}: {exc}") from None
    if "\n" in text or not PUBLIC_KEY.fullmatch(text):
        raise OnboardingError(f"onboarding.{what}: not one OpenSSH public key line (type, key, optional comment)")
    return text


def desired(config: Any) -> dict[str, Any]:
    """What every host gets, from posture.yaml: shown in the plan, so the approver sees it."""
    onboarding = config.onboarding
    if onboarding.scan_user == onboarding.patch_user:
        raise OnboardingError("onboarding.scan_user and patch_user must be different accounts")
    patch_options = "restrict" + (f',from="{",".join(onboarding.patch_key_from)}"' if onboarding.patch_key_from else "")
    return {
        "scan_user": onboarding.scan_user,
        "scan_key": "restrict " + public_key(onboarding.scan_public_key_file, "scan_public_key_file"),
        "patch_user": onboarding.patch_user,
        "patch_key": patch_options + " " + public_key(onboarding.patch_public_key_file, "patch_public_key_file"),
        "patch_key_from": list(onboarding.patch_key_from),
        "ssh_user_ca": public_key(onboarding.ssh_user_ca_file, "ssh_user_ca_file")
        if onboarding.ssh_user_ca_file
        else None,
        "profiles": [PROFILE_PREFIX + p for p in config.benchmarks.profiles],
    }


def _flag(words: list[str]) -> tuple[str, Any] | None:
    """A report line that sets one of the host's own facts, as (fact, value); else None."""
    if len(words) == 2 and words[0] in ("sshd_include", "visudo", "sshd_t", "oscap"):
        return words[0], words[1] == "yes"
    if len(words) >= 2 and words[0] == "trustedusercakeys":
        return "other_ca", words[1].lower() not in ("none", CA_FILE.lower()) or len(words) > 2
    if len(words) == 2 and words[0] == "platform" and PLATFORM.fullmatch(words[1]):
        return "platform", words[1]
    return None


def facts(stdout: str) -> dict[str, Any]:
    """onboard_check.yml's report, every value checked (it comes from the host)."""
    found: dict[str, Any] = {"users": {}, "keys": {}, "files": {}, "python": [], "datastreams": [], "uids": {},
                             "placed": {}}  # fmt: skip
    for line in stdout.splitlines():
        words = line.split()
        flag = _flag(words)
        if flag is not None:
            found[flag[0]] = flag[1]
        elif len(words) >= 3 and words[0] == "user":
            found["users"][words[1]] = {
                "present": words[2] == "present",
                "password": words[3] if len(words) > 3 else "",
            }
        elif len(words) == 3 and words[0] == "keys" and re.fullmatch(r"[0-9a-f]{64}|none", words[2]):
            found["keys"][words[1]] = words[2]
        elif len(words) == 3 and words[0] == "file" and re.fullmatch(r"[0-9a-f]{64}|none", words[2]):
            found["files"][words[1]] = words[2]
        elif len(words) == 3 and words[0] == "python" and re.fullmatch(r"\d+\.\d+", words[2]):
            found["python"].append((words[1], tuple(int(x) for x in words[2].split("."))))
        elif len(words) == 2 and words[0] == "datastream" and DATASTREAM.fullmatch(words[1]):
            found["datastreams"] = sorted({*found["datastreams"], words[1]})
        elif len(words) == 3 and words[0] == "uid" and words[2].isdigit():
            found["uids"][words[1]] = int(words[2])
        elif (
            len(words) == 3
            and words[0] == "placed"
            and PLACED.fullmatch(words[1])
            and re.fullmatch(r"[0-9a-f]{64}", words[2])
        ):
            found["placed"][words[1]] = words[2]
    return found


def benchmark_for(
    ctx: ServiceContext, platform: str, cache: dict[str, Any] | None = None
) -> tuple[dict[str, Any] | None, str | None]:
    """({name, path, sha256, version} of posture's pinned datastream for exactly this platform, or
    None; why not, when there is none). `cache`: one reading per platform across a plan's hosts
    (each reading hashes the whole pinned release)."""
    from src.posture.benchmark import PACK, names
    from src.posture.service import content_store

    if cache is not None and platform in cache:
        return cache[platform]
    wanted = names(platform)[:1]
    if not wanted:
        found: tuple[dict[str, Any] | None, str | None] = (
            None, f"posture has no SCAP Security Guide mapping for {platform or 'this platform'}")  # fmt: skip
    else:
        try:
            store = content_store(ctx)
            data = store.member(PACK, wanted[0])  # one verified read; a member it lacks is an error naming it
            found = ({"name": wanted[0], "path": f"{PLACED_DIR}/{wanted[0]}", "sha256": hashlib.sha256(data).hexdigest(),
                      "version": store.version(PACK)}, None)  # fmt: skip
        except PostureError as exc:
            why = "has no" if "has no member" in str(exc) else "cannot be placed:"
            found = (None, f"posture's pinned SCAP Security Guide {why} {wanted[0] if why == 'has no' else exc}")
    if cache is not None:
        cache[platform] = found
    return found


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _contents(want: dict[str, Any], datastreams: list[str], bench: dict[str, Any] | None = None) -> dict[str, str]:
    """Each file the script writes, exactly."""
    every = sorted({*datastreams, *([bench["path"]] if bench else [])})
    scan = "".join(f"{want['scan_user']} ALL=(root) NOPASSWD: /usr/bin/oscap xccdf eval --progress --profile {p} {d}\n"
                   for d in every for p in want["profiles"])  # fmt: skip
    files = {SCAN_SUDOERS: scan, PATCH_SUDOERS: f"{want['patch_user']} ALL=(root) NOPASSWD: ALL\n",
             f"keys:{want['scan_user']}": want["scan_key"] + "\n", f"keys:{want['patch_user']}": want["patch_key"] + "\n"}  # fmt: skip
    if want["ssh_user_ca"]:
        files |= {CA_FILE: want["ssh_user_ca"] + "\n", CA_DROPIN: f"TrustedUserCAKeys {CA_FILE}\n"}
    return files


def changes(want: dict[str, Any], seen: dict[str, Any], bench: dict[str, Any] | None = None) -> list[str]:
    """What the script would change on a host that has `seen` (empty: nothing to do)."""
    found = []
    if bench and not seen.get("oscap"):
        found.append("install the OpenSCAP scanner (openscap-scanner, from the host's own repositories)")
    if bench and seen["placed"].get(bench["path"]) != bench["sha256"]:
        found.append(f"place posture's SCAP Security Guide {bench['version']} at {bench['path']} "
                     f"(sha256 {bench['sha256']})")  # fmt: skip
    for user in (want["scan_user"], want["patch_user"]):
        state = seen["users"].get(user) or {}
        if not state.get("present"):
            found.append(f"create account {user}")
        elif state.get("password") != "*":
            found.append(f"set account {user} to key logins only (its password, or a lock, is replaced by '*')")
    for name, content in _contents(want, seen["datastreams"], bench).items():
        current = (
            seen["keys"].get(name.split(":", 1)[1], "none")
            if name.startswith("keys:")
            else seen["files"].get(name, "none")
        )
        if name == SCAN_SUDOERS and not content:
            continue
        if current != _sha(content):
            found.append(f"write {name.replace('keys:', 'the authorized key of ')}")
    return found


def _heredoc(content: str) -> str:
    if "POSTURE_EOF" in content:
        raise OnboardingError("a value contains the script's end marker")
    return f"<<'POSTURE_EOF'\n{content}POSTURE_EOF\n"


SCRIPT_HEAD = """#!/bin/bash
# CrowdSentinel posture onboarding (plan {plan}) for {host}: run as root, once approved.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
visudo -c >/dev/null || {{ echo "posture: the host's sudoers does not validate; nothing changed" >&2; exit 3; }}

ordinary() {{  # an existing account must be an ordinary one: checked for both before any change
  if getent passwd "$1" >/dev/null; then
    uid=$(id -u "$1") || {{ echo "posture: the user id of $1 could not be read; not taken over" >&2; exit 3; }}
    [ "$uid" -gt 999 ] && [ "$uid" -ne 65534 ] || {{ echo "posture: $1 is a system account; not taken over" >&2; exit 3; }}
  fi
}}

account() {{  # create the account if missing; no password: key logins only ("*", never a locked "!")
  getent passwd "$1" >/dev/null || useradd --create-home --shell /bin/sh --comment "CrowdSentinel posture" "$1"
  usermod -p '*' "$1"
}}

keys() {{  # the account's authorized_keys, exactly stdin, written as the account itself: nothing in its
  # home (which it controls) is ever touched as root, so a link it planted cannot redirect a root write
  runuser -u "$1" -- /bin/sh -c 'umask 077; mkdir -p "$HOME/.ssh" && t=$(mktemp "$HOME/.ssh/.posture.XXXXXX") && cat > "$t" && mv -f "$t" "$HOME/.ssh/authorized_keys"'
}}

sudoers() {{  # a sudoers drop-in, exactly stdin, installed only if visudo accepts it
  local tmp
  tmp=$(mktemp /etc/sudoers.d/.posture.XXXXXX)  # a name with a dot: sudo never reads it
  cat > "$tmp"
  chmod 0440 "$tmp"
  visudo -cf "$tmp" >/dev/null || {{ rm -f "$tmp"; echo "posture: $1 did not validate; not installed" >&2; exit 3; }}
  mv -f "$tmp" "$1"
}}
"""

SCRIPT_OSCAP = """
# the OpenSCAP scanner, from the host's own repositories; benchmark scans need it, onboarding does not
if ! [ -x /usr/bin/oscap ]; then
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y --no-install-recommends openscap-scanner || {{ apt-get update && apt-get install -y --no-install-recommends openscap-scanner; }}
  elif command -v dnf >/dev/null; then dnf -y install openscap-scanner
  elif command -v yum >/dev/null; then yum -y install openscap-scanner
  elif command -v zypper >/dev/null; then zypper -n install openscap-utils
  else false
  fi || echo "posture: the OpenSCAP scanner could not be installed; benchmark scans need it" >&2
fi
"""

SCRIPT_CONTENT = """
# posture's pinned SCAP Security Guide datastream, as approved: checked before it is installed
[ "$(sha256sum < ./{name} | cut -c1-64)" = "{sha256}" ] || {{ echo "posture: the benchmark content is not the approved one; not placed" >&2; exit 3; }}
d={folder}  # root's own folder, never a link or another account's
if [ -L "$d" ] || {{ [ -e "$d" ] && {{ [ ! -d "$d" ] || [ "$(stat -c %u "$d")" != 0 ]; }}; }}; then
  echo "posture: $d is not a folder of root's own; the benchmark content is not placed" >&2; exit 3
fi
install -d -m 0755 -o root -g root "$d"
if [ -L "$d/{name}" ] || {{ [ -e "$d/{name}" ] && [ ! -f "$d/{name}" ]; }}; then
  echo "posture: $d/{name} is not a plain file; the benchmark content is not placed" >&2; exit 3
fi
install -m 0644 -o root -g root ./{name} "$d/.{name}.posture-new"
mv -fT "$d/.{name}.posture-new" "$d/{name}"
"""

SCRIPT_CA = """
# the organisation's SSH user CA, kept only if sshd accepts its configuration (the earlier one back otherwise)
install -m 0644 /dev/stdin {ca_file} {ca}
[ -f {dropin} ] && cp -p {dropin} {dropin}.posture-old
printf 'TrustedUserCAKeys {ca_file}\\n' > {dropin}.posture-new
chmod 0644 {dropin}.posture-new
mv -f {dropin}.posture-new {dropin}
if ! sshd -t; then
  if [ -f {dropin}.posture-old ]; then mv -f {dropin}.posture-old {dropin}; else rm -f {dropin}; fi
  echo "posture: sshd rejected the CA configuration; the earlier one is back" >&2
  exit 4
fi
rm -f {dropin}.posture-old
if systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || {{ [ -f /run/sshd.pid ] && kill -HUP "$(cat /run/sshd.pid)"; }}; then
  echo "posture: sshd reloaded"
else
  echo "posture: sshd could not be reloaded: the CA applies when sshd next restarts"
fi
"""


def script_for(
    plan_id: str, host: str, want: dict[str, Any], seen: dict[str, Any], bench: dict[str, Any] | None = None
) -> str:
    contents = _contents(want, seen["datastreams"], bench)
    parts = [SCRIPT_HEAD.format(plan=plan_id, host=host)]
    parts += [f"\nordinary '{user}'" for user in (want["scan_user"], want["patch_user"])]
    for user in (want["scan_user"], want["patch_user"]):
        parts.append(f"\naccount '{user}'\nkeys '{user}' {_heredoc(contents['keys:' + user])}")
    if bench:
        parts.append(SCRIPT_OSCAP.format())
        parts.append(SCRIPT_CONTENT.format(name=bench["name"], sha256=bench["sha256"], folder=PLACED_DIR))
    if contents[SCAN_SUDOERS]:
        parts.append(f"\nsudoers {SCAN_SUDOERS} {_heredoc(contents[SCAN_SUDOERS])}")
    parts.append(f"\nsudoers {PATCH_SUDOERS} {_heredoc(contents[PATCH_SUDOERS])}")
    if _ca_applies(want, seen):
        parts.append(SCRIPT_CA.format(ca_file=CA_FILE, ca=_heredoc(contents[CA_FILE]).rstrip("\n"), dropin=CA_DROPIN))
    parts.append('\nvisudo -c >/dev/null\necho "posture: onboarded"\n')
    return "".join(parts)


def _ours(user: str, seen: dict[str, Any]) -> bool:
    """A missing account (posture creates it), or an existing one with a known ordinary user id."""
    if not (seen["users"].get(user) or {}).get("present"):
        return True
    uid = seen["uids"].get(user)
    return uid is not None and SYSTEM_UID_MAX < uid != NOBODY_UID


def _ca_applies(want: dict[str, Any], seen: dict[str, Any]) -> bool:
    """Only where sshd reads sshd_config.d, its effective settings were read (sshd -T), and it
    trusts no other user CA: never over one, and never on a guess."""
    return bool(want["ssh_user_ca"] and seen.get("sshd_include") and seen.get("sshd_t") and not seen.get("other_ca"))


def _warnings(want: dict[str, Any], seen: dict[str, Any], why_no_bench: str | None = None) -> list[str]:
    found = []
    if why_no_bench and not seen["datastreams"]:
        found.append(f"{why_no_bench}: the scan account gets no OpenSCAP rule")
    if want["ssh_user_ca"] and not seen.get("sshd_include"):
        found.append("sshd does not include sshd_config.d: the SSH user CA is not configured here")
    if want["ssh_user_ca"] and seen.get("other_ca"):
        found.append("sshd already trusts another user CA: posture's is not added (it would override that one)")
    if want["ssh_user_ca"] and seen.get("sshd_include") and not seen.get("sshd_t"):
        found.append("sshd's effective settings could not be read (sshd -T): the SSH user CA is not configured here")
    if _ca_applies(want, seen):
        found.append("the SSH user CA lets any certificate it signs log in as the accounts its principals name")
    if not want["patch_key_from"]:
        found.append(
            "the patch key may log in from anywhere: set onboarding.patch_key_from to the controller's addresses"
        )
    if not any(version >= PYTHON_MIN for _path, version in seen["python"]):
        found.append(
            f"no Python {PYTHON_MIN[0]}.{PYTHON_MIN[1]}+ for Ansible: install one (EL 8: an AppStream python3.11)"
        )
    return found


def _entry(ctx: ServiceContext, plan_id: str, host: Host, outputs: dict[str, Any], status: str,
           want: dict[str, Any], cache: dict[str, Any] | None = None) -> dict[str, Any]:  # fmt: skip
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target}
    state = outputs.get("state") or {}
    if status != "ok" or state.get("rc") != 0:
        return {**base, "status": "failed", "apply": [], "reasons": [f"the check did not run ({status})"]}
    seen = facts(str(state.get("stdout") or ""))
    bench, why_no_bench = benchmark_for(ctx, seen.get("platform", ""), cache)
    if not seen.get("visudo"):
        return {**base, "status": "refused", "apply": [],
                "reasons": ["visudo is not installed: sudoers rules cannot be checked"]}  # fmt: skip
    system = [u for u in (want["scan_user"], want["patch_user"]) if not _ours(u, seen)]
    if system:
        return {**base, "status": "refused", "apply": [], "reasons": [
            f"{', '.join(system)} is an existing system account (user id {SYSTEM_UID_MAX} or lower, nobody, or not "
            "read): posture never "
            "takes over a system account; choose other onboarding.scan_user/patch_user names"]}  # fmt: skip
    todo = changes(want, seen, bench)
    if not todo:
        return {**base, "status": "unchanged", "apply": [], "reasons": ["already onboarded"],
                "warnings": _warnings(want, seen, why_no_bench)}  # fmt: skip
    script = script_for(plan_id, host.name, want, seen, bench)
    return {**base, "status": "ready", "changes": todo, "apply": todo, "reasons": [],
            "warnings": _warnings(want, seen, why_no_bench), "script": script, "script_sha256": _sha(script),
            **({"benchmark": bench} if bench else {})}  # fmt: skip


def make_plan(ctx: ServiceContext, selector: str, actor: str) -> dict[str, Any]:
    """Check the selected hosts as the onboard identity and store an `onboard` plan."""
    from src.posture import scanning

    config = load_posture_config(ctx.home).config
    require_policy(config)
    want = desired(config)
    selection = scanning._select(ctx, selector, frozenset())
    posix, rows = scanning.scan_plan(ctx, selection, frozenset())
    hosts = tuple(h for h in posix if h.onboard_user and h.onboard_key)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no onboard identity (posture_onboard_user and its key)"}
             for h in posix if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    extravars = {"posture_onboarding_scan_user": want["scan_user"], "posture_onboarding_patch_user": want["patch_user"]}
    run, warning = _recorded_run(ctx, selection, CHECK_PLAYBOOK, hosts, actor, extravars, identity="onboard")
    shutil.rmtree(ctx.home.runs_dir / run.run_id / "collected", ignore_errors=True)
    plan_id = f"plan-{run.run_id}"
    statuses = {r.host: r.status for r in run.hosts}
    trusted = not run.unexpected_hosts and run.status != "scope_violation"
    cache: dict[str, Any] = {}  # one reading of the pinned release per platform
    entries = [_entry(ctx, plan_id, h, run.outputs.get(h.name, {}),
                      statuses.get(h.name, "missing") if trusted else "not trusted", want, cache) for h in hosts]  # fmt: skip
    now, policy = ctx.now(), config.remediation
    plan = {
        "plan_version": 1, "plan_id": plan_id, "kind": "onboard", "created_at": now.isoformat(), "created_by": actor,
        "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(), "selector": selection.result.selector.raw,
        "scope_sha256": _sha256(read_limited(ctx.home.scope_file)), "check_run_id": run.run_id,
        "onboarding": {k: want[k] for k in ("scan_user", "scan_key", "patch_user", "patch_key", "ssh_user_ca")},
        "policy": {"max_fail_percentage": policy.max_fail_percentage}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, plan, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host needs onboarding"
    return {**base, "plan_id": plan_id, "sha256": digest, "status": status, "warning": warning, "plan": plan}
