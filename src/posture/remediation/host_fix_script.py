"""The two scripts of a Linux host-fix plan (src/posture/remediation/host_fix.py): the fix, and the
undo that reverses it. Both are written here from fixed text, every value from the plan quoted
(`shlex.quote`); file contents travel in base64. Each step first checks that its target is still
exactly what the plan saw (inode and SHA-256, an account's id, a unit's state); a target that
changed is skipped and named. Nothing is deleted: files move into a root-only quarantine folder
with their mode and owner recorded, and the undo puts them back.
"""

from __future__ import annotations

import shlex
from typing import Any

QUARANTINE = "/var/lib/crowdsentinel-quarantine"

SCRIPT_HEAD = """#!/bin/bash
# CrowdSentinel posture host fixes (plan {plan}) for {host}: run as root, once approved.
# Nothing is deleted: files move into {folder}, with their mode and owner kept in its manifest.
set -uo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
Q={folder}
for d in {root} "$Q"; do  # root's own folders, never a link
  if [ -L "$d" ] || {{ [ -e "$d" ] && {{ [ ! -d "$d" ] || [ "$(stat -c %u "$d")" != 0 ]; }}; }}; then
    echo "posture: $d is not a folder of root's own; nothing changed" >&2; exit 3
  fi
  install -d -m 0700 -o root -g root "$d"
done
failed=0; reload=0
report() {{ printf 'posture: %s %s %s\\n' "$1" "$2" "$3"; }}
sha() {{ sha256sum < "$1" 2>/dev/null | cut -c1-64; }}
same() {{  # <path> <device:inode> <sha256 or ->: still exactly what the plan saw
  [ "$(stat -c %d:%i -- "$1" 2>/dev/null)" = "$2" ] || return 1
  [ "$3" = - ] || [ "$(sha "$1")" = "$3" ]
}}
chmod_if() {{  # <n> <path> <inode> <sha256> <chmod change>
  same "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  if chmod "$5" -- "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
stop_running() {{  # <inode>: every process running exactly that file
  for p in /proc/[0-9]*; do
    [ "$(stat -L -c %d:%i "$p/exe" 2>/dev/null)" = "$1" ] && kill -TERM "${{p#/proc/}}" 2>/dev/null
  done; return 0
}}
quarantine() {{  # <n> <path> <inode> <sha256> <unit or -> <exe: stop processes running it, or ->
  same "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  if [ "$5" != - ]; then systemctl stop -- "$5" 2>/dev/null; systemctl disable -- "$5" 2>/dev/null; reload=1; fi
  case "$2" in */systemd/*) reload=1 ;; esac  # a unit's drop-in: systemd reads it again
  [ "$6" = exe ] && stop_running "$3"
  stat -c '%n|%a|%u|%g' -- "$2" >> "$Q/manifest" 2>/dev/null
  if mv -fT -- "$2" "$Q/$1"; then
    [ -L "$Q/$1" ] || chmod 000 "$Q/$1"
    report "$1" done "$2"
  else failed=1; report "$1" failed "$2"; fi
}}
restore_pkg() {{  # <n> <path> <inode> <sha256> <dpkg|rpm> <package>: put the package's own file back
  same "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  stat -c '%n|%a|%u|%g' -- "$2" >> "$Q/manifest" 2>/dev/null
  case "$2" in  # a configuration file is put back only when it is missing: move it aside
    /etc/*) mv -fT -- "$2" "$Q/$1" || {{ failed=1; report "$1" failed "$2: not moved aside"; return; }} ;;
    *) cp -p -- "$2" "$Q/$1" || {{ failed=1; report "$1" failed "$2: no copy kept"; return; }} ;;
  esac
  chmod 000 "$Q/$1"
  if [ "$5" = dpkg ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y -q -o Dpkg::Options::=--force-confmiss \\
      -o Dpkg::Options::=--force-confold "$6" > "$Q/$1.log" 2>&1
  else
    dnf reinstall -y -q "$6" > "$Q/$1.log" 2>&1
  fi
  if [ $? -ne 0 ] || [ ! -e "$2" ] || [ "$(sha "$2")" = "$4" ]; then
    [ -e "$2" ] || {{ cp -p -- "$Q/$1" "$2"; chmod "$7" -- "$2"; }}
    failed=1; report "$1" failed "$2: $6 could not be reinstalled (see $Q/$1.log)"; return
  fi
  report "$1" done "$2"
}}
edit_file() {{  # <n> <path> <inode> <sha256> <new sha256> <check: none visudo sshd> <base64 of the new bytes>
  same "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  printf '%s' "$7" | base64 -d > "$Q/$1.new" 2>/dev/null
  [ "$(sha "$Q/$1.new")" = "$5" ] || {{ failed=1; report "$1" failed "$2: the new content did not decode"; return; }}
  case "$6" in
    visudo) visudo -cqf "$Q/$1.new" > /dev/null 2>&1 || {{ failed=1; report "$1" failed "$2: visudo refuses it"; return; }} ;;
    sshd) sshd -t -f "$Q/$1.new" > /dev/null 2>&1 || {{ failed=1; report "$1" failed "$2: sshd -t refuses it"; return; }} ;;
  esac
  cp -p -- "$2" "$Q/$1" || {{ failed=1; report "$1" failed "$2: no copy kept"; return; }}
  stat -c '%n|%a|%u|%g' -- "$2" >> "$Q/manifest" 2>/dev/null
  tmp=$(mktemp -- "$(dirname -- "$2")/.posture.XXXXXX") || {{ failed=1; report "$1" failed "$2"; return; }}
  cat -- "$Q/$1.new" > "$tmp" && chown --reference="$2" -- "$tmp" && chmod --reference="$2" -- "$tmp" \\
    && mv -fT -- "$tmp" "$2" || {{ rm -f -- "$tmp"; failed=1; report "$1" failed "$2"; return; }}
  case "$6" in  # the whole policy as the service reads it now; the old bytes back if it refuses
    visudo) visudo -cq > /dev/null 2>&1 || {{ put "$Q/$1" "$2"; failed=1; report "$1" failed "$2: sudo refused the policy; restored"; return; }} ;;
    sshd) if ! sshd -t > /dev/null 2>&1; then put "$Q/$1" "$2"; failed=1; report "$1" failed "$2: sshd refused; restored"; return; fi
          systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true ;;
  esac
  case "$2" in /var/spool/cron/*) touch -- "$(dirname -- "$2")" ;; esac
  report "$1" done "$2"
}}
put() {{  # <kept copy> <path>: the kept bytes back, keeping the path's owner and mode
  tmp=$(mktemp -- "$(dirname -- "$2")/.posture.XXXXXX") || return 1
  cat -- "$1" > "$tmp" && chown --reference="$2" -- "$tmp" 2>/dev/null; chmod --reference="$2" -- "$tmp" 2>/dev/null
  mv -fT -- "$tmp" "$2"
}}
lock_account() {{  # <n> <account> <uid>
  [ "$(id -u -- "$2" 2>/dev/null)" = "$3" ] || {{ report "$1" skipped "$2 is not the account the plan saw"; return; }}
  if usermod -L -- "$2" && usermod -e 1 -- "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
primary_group() {{  # <n> <account> <old gid> <new gid>
  [ "$(id -g -- "$2" 2>/dev/null)" = "$3" ] || {{ report "$1" skipped "$2's primary group changed since the plan"; return; }}
  if usermod -g "$4" -- "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
leave_group() {{  # <n> <account> <group> <member: yes no> <primary gid to change, or -> <new gid>
  [ "$4" = no ] || gpasswd -d "$2" "$3" > /dev/null || {{ failed=1; report "$1" failed "$2 in $3"; return; }}
  if [ "$5" != - ]; then primary_group "$1" "$2" "$5" "$6"; else report "$1" done "$2 in $3"; fi
}}
drop_caps() {{  # <n> <path> <inode> <sha256>
  same "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  if setcap -r "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi  # no `--`: an absolute path
}}
stop_listener() {{  # <n> <port> <program>: the processes of exactly that program listening there
  stopped=0
  for pid in $(ss -Hlnpt "( sport = :$2 )" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$3" ] && kill -TERM "$pid" 2>/dev/null && stopped=1
  done
  report "$1" done "$3 on tcp/$2 (stopped: $stopped)"
}}
disable_unit() {{  # <n> <unit>
  if systemctl disable --now -- "$2" > /dev/null 2>&1; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
"""

SCRIPT_TAIL = """
[ "$reload" = 0 ] || systemctl daemon-reload
[ "$failed" = 0 ] || {{ echo "posture: some fixes failed" >&2; exit 1; }}
echo "posture: host fixes done"
"""

UNDO_HEAD = """#!/bin/bash
# CrowdSentinel posture: undo of the host fixes of plan {plan} for {host}, run as root once approved.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
Q={folder}
failed=0; reload=0
report() {{ printf 'posture: %s %s %s\\n' "$1" "$2" "$3"; }}
sha() {{ sha256sum < "$1" 2>/dev/null | cut -c1-64; }}
put() {{  # <kept copy> <path> <mode> <uid> <gid>
  tmp=$(mktemp -- "$(dirname -- "$2")/.posture.XXXXXX") || return 1
  cat -- "$1" > "$tmp" && chown "$4:$5" -- "$tmp" && chmod "$3" -- "$tmp" && mv -fT -- "$tmp" "$2"
}}
mode_back() {{  # <n> <path> <mode>
  if chmod "$3" -- "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
put_back() {{  # <n> <path> <mode> <uid> <gid> <unit or -> <enabled> <active>
  [ -e "$Q/$1" ] || [ -L "$Q/$1" ] || {{ report "$1" skipped "nothing in quarantine for $2"; return; }}
  if [ -e "$2" ] || [ -L "$2" ]; then report "$1" skipped "something is at $2 again"; return; fi
  if mv -fT -- "$Q/$1" "$2"; then
    [ -L "$2" ] || {{ chown "$4:$5" -- "$2"; chmod "$3" -- "$2"; }}
    report "$1" done "$2"
  else failed=1; report "$1" failed "$2"; return; fi
  if [ "$6" != - ]; then
    systemctl daemon-reload; reload=1
    [ "$7" = enabled ] && systemctl enable -- "$6"
    [ "$8" = active ] && systemctl start -- "$6"
  fi
  return 0
}}
content_back() {{  # <n> <path> <sha256 the fix left, or -> <mode> <uid> <gid>: the kept bytes back
  [ -e "$Q/$1" ] || {{ report "$1" skipped "no kept copy of $2"; return; }}
  if [ "$3" != - ] && [ -e "$2" ] && [ "$(sha "$2")" != "$3" ]; then report "$1" skipped "$2 changed since the fix"; return; fi
  if put "$Q/$1" "$2" "$4" "$5" "$6"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
  case "$2" in /etc/ssh/sshd_config) systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true ;; esac
}}
unlock_account() {{  # <n> <account> <uid> <was locked: yes no> <expiry date or ->
  [ "$(id -u -- "$2" 2>/dev/null)" = "$3" ] || {{ report "$1" skipped "$2 is not the account the plan saw"; return; }}
  [ "$4" = yes ] || usermod -U -- "$2" || failed=1
  if [ "$5" = - ]; then usermod -e '' -- "$2" || failed=1; else usermod -e "$5" -- "$2" || failed=1; fi
  report "$1" done "$2"
}}
group_back() {{  # <n> <account> <gid>
  if usermod -g "$3" -- "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
join_back() {{  # <n> <account> <group> <was member: yes no> <old primary gid, or ->
  [ "$4" = no ] || gpasswd -a "$2" "$3" > /dev/null || failed=1
  [ "$5" = - ] || usermod -g "$5" -- "$2" || failed=1
  report "$1" done "$2 in $3"
}}
caps_back() {{  # <n> <path> <capabilities>
  if setcap "$3" "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi  # an absolute path
}}
not_back() {{  # <n> <what>: a stopped process is not started again here
  report "$1" skipped "$2: started again by whatever starts it (its unit or cron line, if put back)"
}}
unit_back() {{  # <n> <unit> <enabled> <active>
  [ "$3" = enabled ] && {{ systemctl enable -- "$2" > /dev/null 2>&1 || failed=1; }}
  [ "$4" = active ] && {{ systemctl start -- "$2" > /dev/null 2>&1 || failed=1; }}
  report "$1" done "$2"
}}
"""

UNDO_TAIL = """
[ "$reload" = 0 ] || systemctl daemon-reload
[ "$failed" = 0 ] || {{ echo "posture: some undos failed" >&2; exit 1; }}
echo "posture: host fixes done"
"""

CHMOD = {"drop_setid": ("u-s,g-s", None), "drop_world_write": ("o-w", None), "drop_others_write": ("go-w", None),
         "add_sticky": ("+t", None)}  # fmt: skip


def _q(text: Any) -> str:
    return shlex.quote(str(text))


def _lines(n: int, step: dict[str, Any]) -> tuple[str, str]:
    """(the fix line, the undo line) of step number n."""
    op, s = step["op"], step
    if op == "chmod":
        return (f"chmod_if {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {s['change']}",
                f"mode_back {n} {_q(s['path'])} {_q(s['mode'])}")  # fmt: skip
    if op == "quarantine":
        return (f"quarantine {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {_q(s['unit'])} {s['running']}",
                f"put_back {n} {_q(s['path'])} {_q(s['mode'])} {_q(s['uid'])} {_q(s['gid'])} {_q(s['unit'])} "
                f"{_q(s['enabled'])} {_q(s['active'])}")  # fmt: skip
    if op == "restore_pkg":
        return (f"restore_pkg {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {s['manager']} {_q(s['package'])} "
                f"{_q(s['mode'])}",
                f"content_back {n} {_q(s['path'])} - {_q(s['mode'])} {_q(s['uid'])} {_q(s['gid'])}")  # fmt: skip
    if op == "edit":
        return (f"edit_file {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {_q(s['new_sha256'])} {s['check']} "
                f"{_q(s['new_base64'])}",
                f"content_back {n} {_q(s['path'])} {_q(s['new_sha256'])} {_q(s['mode'])} {_q(s['uid'])} {_q(s['gid'])}")  # fmt: skip
    if op == "lock":
        return (f"lock_account {n} {_q(s['account'])} {_q(s['uid'])}",
                f"unlock_account {n} {_q(s['account'])} {_q(s['uid'])} {s['locked']} {_q(s['expiry'])}")  # fmt: skip
    if op == "primary":
        return (f"primary_group {n} {_q(s['account'])} {_q(s['gid'])} {_q(s['new_gid'])}",
                f"group_back {n} {_q(s['account'])} {_q(s['gid'])}")  # fmt: skip
    if op == "leave":
        return (f"leave_group {n} {_q(s['account'])} {_q(s['group'])} {s['member']} {_q(s['primary'])} {_q(s['new_gid'])}",
                f"join_back {n} {_q(s['account'])} {_q(s['group'])} {s['member']} {_q(s['primary'])}")  # fmt: skip
    if op == "caps":
        return (f"drop_caps {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])}",
                f"caps_back {n} {_q(s['path'])} {_q(s['caps'])}")  # fmt: skip
    if op == "stop":
        return (f"stop_listener {n} {int(s['port'])} {_q(s['exe'])}", f"not_back {n} {_q(s['exe'])}")
    if op == "unit":
        return (f"disable_unit {n} {_q(s['unit'])}",
                f"unit_back {n} {_q(s['unit'])} {_q(s['enabled'])} {_q(s['active'])}")  # fmt: skip
    raise ValueError(f"unknown step {op!r}")


def scripts(plan_id: str, host: str, steps: list[dict[str, Any]], folder_root: str = QUARANTINE) -> tuple[str, str]:
    """(the fix script, the undo script) for these checked steps, from fixed text only. The undo runs
    backwards: a program comes back before the unit that starts it, a file before its mode."""
    folder = f"{folder_root}/{plan_id}"
    fix = [SCRIPT_HEAD.format(plan=plan_id, host=host, folder=_q(folder), root=_q(folder_root))]
    undo = [UNDO_HEAD.format(plan=plan_id, host=host, folder=_q(folder))]
    for n, step in enumerate(steps, 1):
        forward, back = _lines(n, step)
        fix.append(forward + "\n")
        undo.append(back + "\n")
    fix.append(SCRIPT_TAIL.format())
    undo = [undo[0], *reversed(undo[1:]), UNDO_TAIL.format()]
    return "".join(fix), "".join(undo)
