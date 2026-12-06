"""`posture remediate plan --layer integrity` on Windows hosts: fix what the Windows autostart check
found (scanners `windows-autostart` and `windows-autostart-admin`), never deleting, with an undo
for every change.

- A program without a valid signature, or a system program replaced by a copy of another: when
  Windows protects the file (SfcIsFileProtected), System File Checker puts Windows' own copy back
  and nothing else changes; when an administrator finds its signature valid (the scan identity
  could not check it), nothing changes. Otherwise the entries that start it are disabled (a
  service's start type and the service stopped; a Run-style value removed, or only that program
  taken out of a value that lists several, never leaving it empty; a scheduled task disabled; a
  startup-folder file moved aside), then the file is moved into the quarantine folder.
- Something an account that is not an administrator may change (a program, its folder, a folder
  of the machine PATH or a startup folder, a service's registry key or its own descriptor): write
  is taken from those accounts (src/posture/remediation/win_acl.py), proved with the check's own
  ACL code. A drive's root is never changed. A folder of the machine PATH that does not exist, and
  that another account may create, leaves the PATH.
- A program redirected through Image File Execution Options or silent-exit monitoring: the value
  that redirects it is removed.

An entry is changed only when the flagged program is the one Windows starts for it (the first
path it tries), never when it is a later candidate of a search. Two read-only runs as the host's
Windows patch identity come first: remediate_windows_fix_collect.yml reads every autostart entry
with the check's own collector, the controller works out which entries start what each finding
names (src/posture/scanners/windows_entries.py), and remediate_windows_fix_facts.yml reads each
target as it is now. Every value the host sends is checked before it is used; a host whose answer
cannot be read gets a row saying so and never stops the others. The plan holds the fix and the
undo (src/posture/remediation/win_fix_script.py), both in its hash.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import replace
from datetime import timedelta
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.inventory.models import Host
from src.posture.remediation import plans, win_acl
from src.posture.remediation.planner import Criteria, require_policy
from src.posture.remediation.win_fix_script import NotAscii, scripts
from src.posture.scanners import windows_acl as acl
from src.posture.scanners import windows_autostart as judge
from src.posture.scanners import windows_entries as we
from src.posture.service import ServiceContext, _new_run_id, _recorded_run, _sha256, findings_query, read_limited

COLLECT, FACTS = "remediate_windows_fix_collect.yml", "remediate_windows_fix_facts.yml"
SCANNERS = ("windows-autostart", "windows-autostart-admin")
RULES = ("persistence.unsigned_autorun", "integrity.unsigned_system_file", "persistence.replaced_program",
         "persistence.hijackable_autorun", "persistence.redirected_program",
         "persistence.encoded_autorun")  # fmt: skip
VALUE_KINDS = {"run", "user_run", "ifeo", "silent_exit", "cmd_autorun", "appinit", "lsa", "netsh", "native",
               "print_monitor", "time_provider", "profiler", "winlogon"}  # entries that are a registry value  # fmt: skip
SEPARATORS = {"winlogon": ",", "appinit": " "}  # values that list several programs in one string
REGISTRY_KINDS = {"String", "ExpandString", "MultiString", "DWord", "QWord"}
UNSIGNED = ("persistence.unsigned_autorun", "integrity.unsigned_system_file")
NOT_VALID = ("NotSigned", "HashMismatch", "NotTrusted", "NotSupportedFileFormat", "Incompatible")  # an
# administrator's check says it has no valid signature (a .bat or .cmd cannot carry one)
MAX_STEPS = 300
MAX_EARLIER = 16  # paths Windows tries before a flagged one, read for one entry
MAX_HOST_ERRORS = (KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError, binascii.Error,
                   UnicodeError)  # fmt: skip
PATH_KEY = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
_WINDOWS_PATH = re.compile(r"[A-Za-z]:\\[^\x00-\x1f\"<>|*?]{0,1000}")
_DRIVE_ROOT = re.compile(r"[A-Za-z]:\\?")
# folders every user may write by design (Windows makes them so): narrowing one breaks that for everyone
_SHARED = re.compile(r"[A-Za-z]:\\(?:Users\\Public(?:\\(?!Desktop\Z)[^\\]+)?|ProgramData|Windows\\Temp)",
                     re.IGNORECASE)  # Public\Desktop is not users' to write by default: narrowed when it is  # fmt: skip
_SHA = re.compile(r"[0-9a-f]{64}")
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def _own(finding: dict[str, Any]) -> bool:
    return any(s.get("scanner") in SCANNERS for s in (finding.get("posture") or {}).get("sources") or [])


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, list[dict[str, Any]]]:
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, list[dict[str, Any]]] = {}
    offset = 0
    while by_id:
        page = findings_query(ctx, Filters(hosts=tuple(by_id), layers=("integrity",), states=ACTIVE_STATES,
                                           severities=criteria.severities, limit=500, offset=offset))  # fmt: skip
        for finding in page["findings"]:
            fingerprint = finding["posture"]["fingerprint"]
            rule = (finding.get("rule") or {}).get("id")
            host_id = str((finding.get("host") or {}).get("id") or "").lower()
            picked = not criteria.fingerprints or any(fingerprint.startswith(p) for p in criteria.fingerprints)
            if host_id in by_id and picked and _own(finding) and rule in RULES:
                found.setdefault(host_id, []).append(finding)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return found


class _Plan:
    def __init__(self, collected: we.Collected) -> None:
        self.collected = collected
        self.steps: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.requests: list[dict[str, str]] = []
        self._asked: dict[str, int] = {}
        self.verdict: dict[str, str] = {}  # a flagged file: move, protected, valid, gone
        self.missing: set[str] = set()  # paths the facts say are not there
        self.kept: set[str] = set()  # flagged files an entry needs and posture cannot change: they stay
        self._starts: dict[str, list[tuple[we.Entry, tuple[str, ...]]]] | None = None

    def ask(self, request: dict[str, str]) -> int:
        key = json.dumps(request, sort_keys=True)
        if key not in self._asked:
            self._asked[key] = len(self.requests)
            self.requests.append(request)
        return self._asked[key]

    def note(self, target: str, why: str) -> None:
        self.notes.append(f"{target[:200]}: {why}")

    def starting(self, path: str) -> list[tuple[we.Entry, tuple[str, ...]]]:
        """(entry, the paths Windows tries before `path` for it) for each entry that may start
        `path` (an unquoted path with spaces, or a bare name, is tried path by path, and the scan
        flags the first that exists): indexed once."""
        if self._starts is None:
            self._starts = {}
            for entry in self.collected.entries:
                for target in we.starts(entry, self.collected.env).targets:
                    for i, candidate in enumerate(target.candidates):
                        self._starts.setdefault(candidate.lower(), []).append((entry, tuple(target.candidates[:i])))
        return list(dict.fromkeys(self._starts.get(path.lower(), [])))


def _intents(plan: _Plan, finding: dict[str, Any]) -> list[dict[str, Any]]:
    """What to change for one finding, before the facts: [{op, ..., ask: request index}]."""
    rule, path = finding["rule"]["id"], str((finding.get("package") or {}).get("path") or "")
    fp = finding["posture"]["fingerprint"]
    if rule == "persistence.redirected_program":
        return [{"op": "value_remove", "fp": fp, "key": e.k, "value": e.n, "ask": plan.ask({"t": "value", "k": e.k, "n": e.n})}
                for e in plan.collected.entries if e.label() == path and e.m in ("ifeo", "silent_exit")]  # fmt: skip
    if rule == "persistence.encoded_autorun":  # the entry that hides its code is turned off (the undo turns it on)
        return _encoded_off(plan, fp, path)
    if rule == "persistence.hijackable_autorun" and not _WINDOWS_PATH.fullmatch(path):
        return _service_access(plan, fp, path)
    if not _WINDOWS_PATH.fullmatch(path):
        plan.note(path, "not a local path posture can name: fix it by hand")
        return []
    if rule == "persistence.hijackable_autorun":
        return _file_access(plan, fp, path)
    intents = [{"op": "file", "fp": fp, "path": path, "rule": rule, "ask": plan.ask({"t": "file", "p": path})}]
    if rule != "integrity.unsigned_system_file":
        _own_shell(plan, path)
        for entry, earlier in plan.starting(path):  # changed only if Windows reaches `path` for it (the
            # paths it tries first are missing on the host, read with the facts)
            asks = [plan.ask({"t": "file", "p": c}) for c in earlier if _WINDOWS_PATH.fullmatch(c)][:MAX_EARLIER]
            if len(asks) < len(earlier):
                plan.note(f"{entry.m} {entry.label()}", f"Windows may start another program before {path}: left alone")
                if entry.m in SEPARATORS:
                    plan.kept.add(path.lower())  # it may be what logon needs: the program stays
                continue
            intents += [{**i, "earlier": asks} for i in _entry_off(plan, fp, entry, path)]
    return intents


def _own_shell(plan: _Plan, path: str) -> None:
    """A program that is one account's own logon shell (a Shell or Userinit value in its own Winlogon
    key) stays, so that account still gets a desktop; but only when nothing outside that account's
    own registry starts it: an account cannot shield a service's program by naming it its shell."""
    starting = [entry for entry, _earlier in plan.starting(path)]
    shells = [e for e in starting if e.m == "user_run" and e.n.lower() in ("shell", "userinit")
              and e.k.rstrip("\\").lower().endswith("\\winlogon")]  # fmt: skip
    if not shells:
        return
    hive = shells[0].k.split("\\", 2)[:2]
    if all(e.m == "user_run" and e.k.split("\\", 2)[:2] == hive for e in starting):
        plan.kept.add(path.lower())  # moving it leaves that account no desktop
        plan.note(
            f"{shells[0].k}\\{shells[0].n}", f"{path} is this account's logon shell: fix it by hand (the program stays)"
        )
    else:
        plan.note(f"{shells[0].k}\\{shells[0].n}", f"{path} is also an account's logon shell: that account gets no "
                  "desktop until its Shell value is fixed by hand")  # fmt: skip


def task_folder(path: str, name: str) -> str | None:
    """The folder of a scheduled task, as Get-ScheduledTask -TaskPath takes it ('\\' or '\\A\\B\\'). The
    collector records the scheduler's own path, which ends with the task's name ('\\LabTask'); a path
    that does not (no collector of ours sends one) is no task posture can name: None."""
    if not name or not path.startswith("\\") or not path.endswith("\\" + name):
        return None
    return path[: len(path) - len(name)]


def _rule(step: dict[str, Any]) -> str:
    """One step as the plan's text view lists it for the approver: a task by folder and name."""
    if step["op"] == "task_off":
        return f"task_off {step['path']}{step['name']}"
    return f"{step['op']} {step.get('path') or step.get('name') or (step.get('key', '') + chr(92) + step.get('value', ''))}"


def _encoded_off(plan: _Plan, fp: str, path: str) -> list[dict[str, Any]]:
    """Turning off the entry that runs PowerShell code hidden in an encoded command, only while the
    host still has it so (a finding from before the entry was cleaned names a working one now)."""
    named = [e for e in plan.collected.entries if e.label() == path]
    hiding = [e for e in named if _runs_encoded(e, plan.collected.env)]
    intents = [i for e in hiding for i in _entry_off(plan, fp, e, path)]
    if intents:
        plan.verdict[path.lower()] = "off"  # its own verdict: the entry goes off, no file moves
    elif named and not hiding:
        plan.note(path, "it no longer runs an encoded command; nothing to do")
    elif not named:
        plan.note(path, "no such entry now; nothing to do")
    return intents


def _runs_encoded(entry: we.Entry, env: dict[str, str]) -> bool:
    """Whether the entry, as the host has it now, runs PowerShell code hidden in an encoded command."""
    return any(note.startswith(we.wc.ENCODED) for note in we.starts(entry, env).notes)


def _entry_off(plan: _Plan, fp: str, entry: we.Entry, path: str) -> list[dict[str, Any]]:
    """Disabling one entry that starts `path` (applied only when the file is moved aside)."""
    base = {"fp": fp, "for": path}
    if entry.m == "service":
        name = entry.k.rstrip("\\").rsplit("\\", 1)[-1]
        return [{**base, "op": "service_off", "name": name, "ask": plan.ask({"t": "svc", "n": name})}]
    if entry.m == "task":
        folder = task_folder(entry.k, entry.n)
        if folder is None:
            plan.note(
                f"task {entry.k}", f"it starts {path}, and its path does not end with its name: disable it by hand"
            )
            return []
        return [{**base, "op": "task_off", "path": folder, "name": entry.n,
                 "ask": plan.ask({"t": "task", "p": folder, "n": entry.n})}]  # fmt: skip
    if entry.m == "startup" and entry.x and _WINDOWS_PATH.fullmatch(entry.x):
        return [
            {**base, "op": "file", "path": entry.x, "rule": "startup", "ask": plan.ask({"t": "file", "p": entry.x})}
        ]
    if entry.m in VALUE_KINDS and entry.k.upper().startswith("HKEY_LOCAL_MACHINE\\"):
        return [{**base, "op": "value", "key": entry.k, "value": entry.n, "entry": entry,
                 "ask": plan.ask({"t": "value", "k": entry.k, "n": entry.n})}]  # fmt: skip
    plan.note(f"{entry.m} {entry.label()}", f"it starts {path}: disable it by hand (posture does not change this kind)")
    return []


def _service_access(plan: _Plan, fp: str, label: str) -> list[dict[str, Any]]:
    entry = next((e for e in plan.collected.entries if e.label() == label and e.m == "service"), None)
    if entry is None:
        plan.note(label, "no such entry now; nothing to do")
        return []
    name = entry.k.rstrip("\\").rsplit("\\", 1)[-1]
    return [
        {"op": "key_access", "fp": fp, "key": entry.k, "ask": plan.ask({"t": "key", "k": entry.k})},
        {"op": "service_access", "fp": fp, "name": name, "ask": plan.ask({"t": "svc", "n": name})},
    ]


def _file_access(plan: _Plan, fp: str, path: str) -> list[dict[str, Any]]:
    intents = [{"op": "access", "fp": fp, "path": path, "about": path, "ask": plan.ask({"t": "file", "p": path})}]
    folder = judge.parent(path)
    if folder and folder != path:
        intents.append({"op": "access", "fp": fp, "path": folder, "ask": plan.ask({"t": "file", "p": folder})})
    if any(
        e.m == "path" and (e.d or "").rstrip("\\").lower() == path.rstrip("\\").lower() for e in plan.collected.entries
    ):
        intents.append(
            {"op": "path_entry", "fp": fp, "path": path, "ask": plan.ask({"t": "value", "k": PATH_KEY, "n": "Path"})}
        )
    return intents


# --- from what the host says now to the steps ---------------------------------------------------

_ORDER = {"file": 0, "access": 1, "key_access": 1, "service_access": 1, "path_entry": 2, "value_remove": 2,
          "value": 3, "service_off": 3, "task_off": 3}  # a file's verdict before what depends on it  # fmt: skip


def _step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    op = intent["op"]
    target = str(intent.get("path") or intent.get("name") or intent.get("key"))
    if op == "task_off":
        target = f"{intent['path']}{intent['name']}"  # the task as Task Scheduler names it
    if not isinstance(fact, dict) or fact.get("ok") is not True:
        plan.note(target, f"not read ({str((fact or {}).get('why') if isinstance(fact, dict) else 'no answer')[:60]})")
        return
    if fact.get("exists") is not True:
        plan.missing.add(target.lower())
        if op not in ("access", "path_entry"):
            plan.note(target, "no longer there; nothing to do")
            plan.verdict.setdefault(target.lower(), "gone")
        if op != "path_entry":
            return
    if "for" in intent and plan.verdict.get(intent["for"].lower()) not in ("move", "off"):
        return  # the file is Windows' own (put back by System File Checker), valid, or gone: its entries stay
    {"file": _file_step, "service_off": _service_step, "task_off": _task_step, "value": _value_step,
     "value_remove": _value_step, "path_entry": _path_step, "access": _access_step, "key_access": _access_step,
     "service_access": _access_step}[op](plan, intent, fact)  # fmt: skip


def _settle(plan: _Plan, path: str, verdict: str) -> None:
    """A file's verdict when one finding needs no change to it: never over another finding's that
    moves or repairs the file (the file moves; whatever starts it is turned off with it)."""
    if plan.verdict.get(path.lower()) not in ("move", "protected"):
        plan.verdict[path.lower()] = verdict


def _file_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    path = intent["path"]
    if fact.get("folder") is True:
        plan.note(path, "a folder, not a program: left alone")
        return
    if not _SHA.fullmatch(str(fact.get("sha256") or "")):
        plan.note(path, "its content was not read; left alone")
        return
    if intent["rule"] in UNSIGNED:  # a replaced program is a copy of a signed one: its signature says nothing
        sig = fact.get("sig")
        if sig == "Valid":
            _settle(plan, path, "valid")
            plan.note(path, "its signature is valid when an administrator reads it (the scan identity could not "
                            "check it): nothing to fix")  # fmt: skip
            return
        if not (sig in NOT_VALID or (sig == "UnknownError" and fact.get("signer") is True)):
            _settle(plan, path, "unconfirmed")
            plan.note(path, f"an administrator's check could not confirm it is unsigned ({str(sig)[:40]}): left alone")
            return
    if intent["rule"] == "persistence.replaced_program" and not fact.get("twin"):
        _settle(plan, path, "valid")  # the host now: not a copy of another program (Windows' own file, or changed)
        plan.note(path, "no longer a copy of the program its version resource names: nothing to fix")
        return
    protected = fact.get("protected") is True and intent["rule"] != "startup"
    plan.verdict[path.lower()] = "protected" if protected else "move"
    plan.steps.append({"op": "sfc" if protected else "quarantine", "path": path, "sha256": fact["sha256"],
                       "sddl": str(fact.get("sddl") or ""), "findings": [intent["fp"]],
                       **({"for": intent["for"]} if "for" in intent else {})})  # fmt: skip


def _service_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    start = fact.get("start")
    if not isinstance(start, int) or isinstance(start, bool) or not 0 <= start <= 4:
        plan.note(intent["name"], "its start type was not read; left alone")
        return
    if start == 4:
        plan.note(intent["name"], "already disabled; nothing to do")
        return
    plan.steps.append({"op": "service_off", "name": intent["name"], "start": start, "for": intent["for"],
                       "running": fact.get("running") is True, "findings": [intent["fp"]]})  # fmt: skip


def _task_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    plan.steps.append({"op": "task_off", "path": intent["path"], "name": intent["name"], "for": intent["for"],
                       "enabled": fact.get("enabled") is True, "findings": [intent["fp"]]})  # fmt: skip


def _registry(fact: dict[str, Any]) -> tuple[str, str] | None:
    """(kind, data as base64) of a value the facts read, when posture can write it back."""
    kind, data = str(fact.get("kind") or ""), str(fact.get("data") or "")
    if kind not in REGISTRY_KINDS or not _B64.fullmatch(data):
        return None
    return kind, data


def _value_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    where = f"{intent['key']}\\{intent['value']}"
    read = _registry(fact)
    if read is None:
        plan.note(where, "its value is of a kind posture does not write back; left alone")
        return
    kind, data = read
    base = {"key": intent["key"], "value": intent["value"], "kind": kind, "data": data, "findings": [intent["fp"]],
            **({"for": intent["for"]} if "for" in intent else {})}  # fmt: skip
    entry: we.Entry | None = intent.get("entry")
    separator = "\0" if kind == "MultiString" else SEPARATORS.get(entry.m if entry else "")
    if intent["op"] == "value_remove" or separator is None:
        plan.steps.append({"op": "value_remove", **base})
        return
    text = base64.b64decode(data).decode("utf-8", "replace")
    parts = [p for p in text.split(separator) if p.strip()]
    kept = [p for p in parts if not _starts(entry, p, intent["for"], plan.collected.env)]
    if len(kept) == len(parts):
        plan.note(where, f"posture could not find which part starts {intent['for']}")
        return
    if not kept:
        plan.kept.add(intent["for"].lower())
        plan.note(where, f"{intent['for']} is all it lists: emptying it, or moving the program, could stop the "
                         "machine starting or anyone logging on: fix it by hand (the program stays)")  # fmt: skip
        return
    earlier = next((i for i, st in enumerate(plan.steps) if st["op"] == "value_set" and st["key"] == intent["key"]
                    and st["value"] == intent["value"] and st["data"] == data), None)  # fmt: skip
    if earlier is not None:  # another flagged program of the same value: one step takes both out
        before = base64.b64decode(plan.steps[earlier]["new"]).decode("utf-8", "replace")
        kept = [
            p for p in before.split(separator) if p.strip() and not _starts(entry, p, intent["for"], plan.collected.env)
        ]
        if not kept:
            plan.kept.add(intent["for"].lower())
            return
    new = separator.join(kept) + (separator if text.endswith(separator) and separator != "\0" else "")
    step = {"op": "value_set", **base, "new": base64.b64encode(new.encode()).decode()}
    if earlier is None:
        plan.steps.append(step)
        return
    merged = {**plan.steps[earlier], "new": step["new"], "findings": [*plan.steps[earlier]["findings"], intent["fp"]]}
    plan.steps = [merged if i == earlier else st for i, st in enumerate(plan.steps)]


def _starts(entry: we.Entry | None, part: str, path: str, env: dict[str, str]) -> bool:
    """`part` of a listing value starts `path`, read as the entry's own mechanism reads it."""
    if entry is None:
        return False
    one = replace(entry, c=part) if entry.c is not None else replace(entry, lib=part)
    return any(c.lower() == path.lower() for t in we.starts(one, env).targets for c in t.candidates)


def _path_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    if intent["path"].lower() not in plan.missing:
        return  # a PATH folder that exists keeps its place (its permissions are narrowed instead)
    read = _registry(fact)
    if read is None or fact.get("exists") is not True:
        return
    kind, data = read
    text = base64.b64decode(data).decode("utf-8", "replace")
    parts = text.split(";")
    kept = [p for p in parts if we.wc.windows_path(p, plan.collected.env).rstrip("\\").lower()
            != intent["path"].rstrip("\\").lower()]  # fmt: skip
    if len(kept) == len(parts):
        return
    plan.steps.append({"op": "value_set", "key": PATH_KEY, "value": "Path", "kind": kind, "data": data,
                       "new": base64.b64encode(";".join(kept).encode()).decode(), "findings": [intent["fp"]]})  # fmt: skip


def _access_step(plan: _Plan, intent: dict[str, Any], fact: dict[str, Any]) -> None:
    kind = {"access": "file", "key_access": "key", "service_access": "service"}[intent["op"]]
    target = str(intent.get("path") or intent.get("key") or intent.get("name"))
    if kind == "file" and _DRIVE_ROOT.fullmatch(target):
        plan.note(target, "a drive's root: posture never changes its permissions (they pass to everything on it)")
        return
    if kind == "file" and fact.get("folder") is True and _SHARED.fullmatch(target.rstrip("\\")):
        if intent.get("about") == target:  # the finding is the folder itself (the machine PATH, a startup place)
            plan.note(target, "a folder every user may write by design, where Windows looks for programs: posture "
                              "never narrows it; take it out of the machine PATH (or that startup place) by hand")  # fmt: skip
        else:
            plan.note(target, "a folder every user may write by design: posture never narrows it; move the program "
                              "out of it (to a folder only administrators may change)")  # fmt: skip
        return
    sddl = str(fact.get("sddl") or "")
    descriptor = acl.parse(sddl, plan.collected.domain_sid)
    if not acl.writers(descriptor, win_acl.WANTED[kind], plan.collected.admins):
        return  # only administrators may change it: nothing to narrow
    try:
        new = win_acl.narrowed(sddl, kind, plan.collected.admins, plan.collected.domain_sid)
    except win_acl.Unfixable as exc:
        plan.note(target, str(exc))
        return
    if kind == "service":
        plan.steps.append({"op": "service_sd", "name": intent["name"], "sddl": sddl, "new": _keep_sacl(sddl, new),
                           "findings": [intent["fp"]]})  # fmt: skip
    else:
        plan.steps.append({"op": "acl", "kind": kind, "path": target, "sddl": sddl, "new": new,
                           "findings": [intent["fp"]]})  # fmt: skip


def _keep_sacl(sddl: str, dacl: str) -> str:
    """A service's whole descriptor for `sc.exe sdset`: the new DACL, and its SACL as it was."""
    sacl = re.search(r"S:[A-Z]*(?:\([^()]*\))*", sddl)
    return dacl + (sacl[0] if sacl else "")


def _merge(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One step per target: the same change asked by several findings addresses them all."""
    merged: dict[str, dict[str, Any]] = {}
    for step in steps:
        key = json.dumps({k: v for k, v in step.items() if k != "findings"}, sort_keys=True)
        if key in merged:
            merged[key]["findings"] = sorted({*merged[key]["findings"], *step["findings"]})
        else:
            merged[key] = dict(step)
    order = {"value_remove": 0, "value_set": 0, "service_off": 1, "task_off": 1, "service_sd": 2, "acl": 2,
             "quarantine": 3, "sfc": 3}  # entries off first, then permissions, then files  # fmt: skip
    return sorted(merged.values(), key=lambda s: order[s["op"]])[:MAX_STEPS]


def _reached(intent: dict[str, Any], answers: list[Any]) -> bool | None:
    """Windows reaches the flagged program for this entry: every path it tries first is missing (a
    folder of that name is no program); False when one is there, None when one was not read."""
    for ask in intent.get("earlier", []):
        fact = answers[ask] if ask < len(answers) else None
        if not isinstance(fact, dict) or fact.get("ok") is not True:
            return None
        if fact.get("exists") is True and fact.get("folder") is not True:
            return False
    return True


def _host_steps(plan: _Plan, intents: list[dict[str, Any]], answers: list[Any]) -> None:
    for intent in sorted(intents, key=lambda i: _ORDER.get(i["op"], 9)):
        reached = _reached(intent, answers)
        if reached is not True:
            plan.note(str(intent.get("name") or intent.get("value") or intent.get("path")),
                      f"Windows starts another program before {intent['for']} for it, or posture cannot tell: left alone")  # fmt: skip
            entry = intent.get("entry")
            if reached is None and entry is not None and entry.m in SEPARATORS:
                plan.kept.add(intent["for"].lower())  # it may be what logon needs: the program stays
            continue
        fact = answers[intent["ask"]] if intent["ask"] < len(answers) else {"ok": False, "why": "no answer"}
        _step(plan, intent, fact)
    if plan.kept:  # a program an entry needs and posture cannot change: neither it nor its other entries change
        plan.steps = [s for s in plan.steps if str(s.get("for") or s.get("path") or "").lower() not in plan.kept
                      or s["op"] == "sfc" or (s["op"] != "quarantine" and "for" not in s)]  # fmt: skip
        # (System File Checker puts Windows' own copy back in place: no entry breaks)
    moved = {st["path"].lower(): i for i, st in enumerate(plan.steps) if st["op"] == "quarantine"}
    if moved:  # a file that moves needs no narrowing: its undo puts its own descriptor back, and its findings
        # of who may change it are settled by the move
        credit: dict[int, list[str]] = {i: [] for i in moved.values()}
        for st in plan.steps:
            if st["op"] == "acl" and st["kind"] == "file" and st["path"].lower() in moved:
                credit[moved[st["path"].lower()]] += st["findings"]
        plan.steps = [{**st, "findings": sorted({*st["findings"], *credit.get(i, [])})} for i, st in enumerate(plan.steps)
                      if not (st["op"] == "acl" and st["kind"] == "file" and st["path"].lower() in moved)]  # fmt: skip
        # nor does its folder, when the folder is narrowed only for files that move (C:\\Users\\Public is
        # every user's by design: a planted program there is moved and its entries disabled, the
        # folder left as Windows made it)
        settled = {f for st in plan.steps if st["op"] == "quarantine" for f in st["findings"]}
        parents = {judge.parent(path).lower() for path in moved}
        plan.steps = [st for st in plan.steps if not (st["op"] == "acl" and st["kind"] == "file"
                      and st["path"].lower() in parents and set(st["findings"]) <= settled)]  # fmt: skip


def _entry(
    plan_id: str, host: Host, findings: list[dict[str, Any]], plan: _Plan | None, why: str | None
) -> dict[str, Any]:
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target,
            "findings": sorted(f["posture"]["fingerprint"] for f in findings), "manual": []}  # fmt: skip
    if plan is None or why:
        return {**base, "status": "failed", "reasons": [why or "not read"], "notes": [], "rules": []}
    steps = _merge(plan.steps)
    if not steps:
        return {**base, "status": "nothing_to_do", "reasons": [], "notes": plan.notes, "rules": []}
    try:
        fix, undo = scripts(plan_id, host.name, steps)
    except NotAscii as exc:
        return {**base, "status": "refused", "reasons": [str(exc)], "notes": plan.notes, "rules": []}
    return {**base, "status": "ready", "reasons": [], "notes": plan.notes, "actions": steps,
            "rules": [_rule(s) for s in steps],
            "findings": sorted({f for s in steps for f in s["findings"]}),
            "script": fix, "script_sha256": hashlib.sha256(fix.encode()).hexdigest(),
            "undo": undo, "undo_sha256": hashlib.sha256(undo.encode()).hexdigest()}  # fmt: skip


def _collect(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str) -> dict[str, Any]:
    """{host: Collected, or why not}: the first read-only run."""
    run, _warning = _recorded_run(ctx, selection, COLLECT, hosts, actor,
                                  {"posture_collect_max_entries": we.MAX_ENTRIES}, identity="winpatch")  # fmt: skip
    if run.unexpected_hosts or run.status == "scope_violation":
        return {h.name: "the run touched hosts outside the selection" for h in hosts}
    statuses = {r.host: r.status for r in run.hosts}
    found: dict[str, Any] = {}
    for host in hosts:
        answer = (run.outputs.get(host.name) or {}).get("autostart") or {}
        if statuses.get(host.name) != "ok":
            found[host.name] = f"the collection did not run ({statuses.get(host.name, 'not run')})"
            continue
        try:
            collected = we.parse(str(answer.get("stdout") or ""))
        except (we.EntriesError, *MAX_HOST_ERRORS) as exc:
            found[host.name] = f"the host's answer could not be read ({type(exc).__name__})"
            continue
        found[host.name] = collected if collected.elevated else "the patch identity has no elevated token"
    return found


def _facts(ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str,
           planned: dict[str, tuple[Any, list]]) -> dict[str, Any]:  # fmt: skip
    """{host: the answers in order, or why not}: the second read-only run."""
    asking = tuple(h for h in hosts if planned[h.name][0].requests)
    if not asking:
        return {}
    files = {h.name: f"winfix-{n}.txt" for n, h in enumerate(asking)}
    inputs = {files[h.name]: base64.b64encode(json.dumps({"r": planned[h.name][0].requests}).encode()) for h in asking}
    run, _warning = _recorded_run(ctx, selection, FACTS, asking, actor, {"posture_remediate_targets": files},
                                  identity="winpatch", inputs=inputs)  # fmt: skip
    statuses = {r.host: r.status for r in run.hosts}
    found: dict[str, Any] = {}
    for host in asking:
        answers: Any = None
        try:
            answer = json.loads(str(((run.outputs.get(host.name) or {}).get("facts") or {}).get("stdout") or ""))
            answers = answer.get("a") if isinstance(answer, dict) else None
        except (ValueError, RecursionError):
            answers = None
        if run.unexpected_hosts or statuses.get(host.name) != "ok" or not isinstance(answers, list):
            found[host.name] = "the facts run failed or its answer could not be read"
            continue
        found[host.name] = answers
    return found


def make_win_fix_plan(ctx: ServiceContext, selector: str, actor: str, criteria: Criteria,
                      acknowledged: frozenset[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    runnable, rows = scanning.scan_plan(ctx, selection, acknowledged, windows=True)
    windows = tuple(h for h in runnable if h.is_windows)
    with_identity = tuple(h for h in windows if h.has_windows_patch_identity)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no Windows patch identity (PSRP, "
              "posture_patch_user, posture_patch_password_file)"} for h in windows if h not in with_identity]  # fmt: skip
    wanted = _wanted(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no Windows autostart finding posture fixes"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    collected = _collect(ctx, selection, hosts, actor)
    planned: dict[str, tuple[Any, list]] = {}
    failed: dict[str, str] = {}
    for host in hosts:
        if not isinstance(collected[host.name], we.Collected):
            failed[host.name] = str(collected[host.name])
            continue
        plan = _Plan(collected[host.name])
        try:  # whatever the host sent, a row for it and never an exception that stops the others
            planned[host.name] = (plan, [i for f in wanted[host.host_id.lower()] for i in _intents(plan, f)])
        except MAX_HOST_ERRORS as exc:
            failed[host.name] = f"the host's entries could not be read ({type(exc).__name__})"
    facts = _facts(ctx, selection, tuple(h for h in hosts if h.name in planned), actor, planned)
    plan_id = f"plan-{_new_run_id(ctx)}"
    entries = []
    for host in hosts:
        plan_here = planned.get(host.name)
        answers = facts.get(host.name, [])
        why = failed.get(host.name) or (answers if isinstance(answers, str) else None)
        if plan_here and why is None:
            try:
                _host_steps(plan_here[0], plan_here[1], answers)
            except MAX_HOST_ERRORS as exc:
                why = f"the host's answer could not be read ({type(exc).__name__})"
        try:  # a host's text that cannot become a script (a lone surrogate) is that host's row
            entries.append(
                _entry(plan_id, host, wanted[host.host_id.lower()], plan_here[0] if plan_here else None, why)
            )
        except MAX_HOST_ERRORS as exc:
            entries.append(_entry(plan_id, host, wanted[host.host_id.lower()], None,
                                  f"the host's answer could not be read ({type(exc).__name__})"))  # fmt: skip
    now, policy = ctx.now(), config.remediation
    document = {
        "plan_version": 1, "plan_id": plan_id, "kind": "winfix", "mode": "fix", "created_at": now.isoformat(),
        "created_by": actor, "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "criteria": criteria.to_dict(), "scan_layers": ["integrity"],
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": False}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, document, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan_id, "sha256": digest, "status": status, "plan": document}
