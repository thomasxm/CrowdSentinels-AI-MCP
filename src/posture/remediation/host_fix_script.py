"""The two scripts of a Linux host-fix plan (src/posture/remediation/host_fix.py): the fix, and the
undo that reverses it. Both are written here from fixed text, every value from the plan quoted
(`shlex.quote`); file contents travel in base64.

On the host, a file is changed only through a descriptor opened on it and checked to be exactly
what the plan saw (device:inode and SHA-256): a path swapped for a link or another file in between
changes nothing (`chmod` and `setcap` act on /proc/self/fd/N, the opened file itself). A file is
moved, and a folder's mode changed, from inside its folder, entered and checked by device:inode
(`inside`): another account that owns the folder's parent cannot send the move elsewhere. New bytes
are staged in the root-only quarantine folder, given the owner and mode the plan saw there, and
moved over the path (`mv -T` replaces the name; it never follows a link at the destination).

Each step the fix completes is recorded in the quarantine folder (`done`, with what the target is
after it). The undo acts only on steps recorded there, only on the very file the fix left (its
device:inode or SHA-256 now), and gives rights back (set-id, write for others, capabilities)
only where every folder above the file is root's own and no other account may write it: where
another account could have swapped the file, the undo says so and changes nothing.
"""

from __future__ import annotations

import shlex
from typing import Any

QUARANTINE = "/var/lib/crowdsentinel-quarantine"

COMMON = """export PATH=/usr/sbin:/usr/bin:/sbin:/bin
Q={folder}
failed=0; reload=0
report() {{ printf 'posture: %s %s %s\\n' "$1" "$2" "$3"; }}
sha() {{ sha256sum < "$1" 2>/dev/null | cut -c1-64; }}
id_of() {{ stat -c %d:%i -- "$1" 2>/dev/null; }}
opened() {{  # <path> <device:inode> <sha256 or ->: open it on fd OPENED, only if it is exactly that file
  [ "$(id_of "$1")" = "$2" ] && [ -f "$1" ] && [ ! -L "$1" ] || return 1  # never opens a FIFO or a device
  exec {{OPENED}}< "$1" 2>/dev/null || return 1
  if [ "$(stat -L -c %d:%i /proc/self/fd/$OPENED 2>/dev/null)" = "$2" ] && {{ [ "$3" = - ] || [ "$(sha /proc/self/fd/$OPENED)" = "$3" ]; }}; then
    return 0
  fi
  exec {{OPENED}}<&-; return 1
}}
closed() {{ exec {{OPENED}}<&- 2>/dev/null; return 0; }}
same_dir() {{  # <path> <device:inode>: the folder at path is exactly that one (never a link)
  [ -d "$1" ] && [ ! -L "$1" ] && [ "$(id_of "$1")" = "$2" ]
}}
inside() {{  # <folder> <device:inode>: work from inside exactly that folder: a name there is then read in
  # that very folder, whatever its path is renamed to or swapped for meanwhile (cd / leaves it)
  cd -P -- "$1" 2>/dev/null && [ "$(stat -c %d:%i . 2>/dev/null)" = "$2" ] && return 0
  cd /; return 1
}}
root_only() {{  # <path>: every folder above it is root's and no other account may write it
  local d u m
  d=$(dirname -- "$1")
  while :; do
    [ -L "$d" ] && return 1
    read -r u m <<EOT
$(stat -c '%u %a' -- "$d" 2>/dev/null)
EOT
    [ "$u" = 0 ] || return 1
    [ $(( 8#${{m:-777}} & 8#022 )) -eq 0 ] || return 1
    [ "$d" = / ] && return 0
    d=$(dirname -- "$d")
  done
}}
mark() {{ printf '%s|%s\\n' "$1" "$2" >> "$Q/done"; }}  # <n> <what the target is after the step>
loaded_by() {{  # <path> <device:inode> <unit or ->: running programs that have that very file mapped,
  # other than ones running it, the unit's own (stopped first) and this run's own session (its sudo, its
  # sshd: the parents in this run's cgroup): "name[pid] in unit", at most three. Not judged here: a
  # library ld.so preloads into every program (its line is scrubbed with it) and a PAM module (it moves
  # only once no PAM line loads it, which is checked)
  who=""; n=0; own=" "
  grep -qFx -- "$1" "${{PRELOAD:-/etc/ld.so.preload}}" 2>/dev/null && return 0
  case "$1" in
    /lib/security/*|/lib64/security/*|/usr/lib/security/*|/usr/lib64/security/*|\\
    /lib/*-linux-gnu*/security/*|/usr/lib/*-linux-gnu*/security/*) return 0 ;;
  esac
  pam=$(grep -rhv '^[[:space:]]*#' /etc/pam.d 2>/dev/null)
  grep -qwF -- "${{1##*/}}" <<<"$pam" && return 0
  p=$$; cg=$(cat "/proc/$$/cgroup" 2>/dev/null)
  while [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null && [ "$(cat "/proc/$p/cgroup" 2>/dev/null)" = "$cg" ]; do
    own="$own$p "; p=$(awk '/^PPid:/ {{print $2; exit}}' "/proc/$p/status" 2>/dev/null)
  done
  for maps in $(grep -lF -- "$1" /proc/[0-9]*/maps 2>/dev/null); do
    pid=${{maps#/proc/}}; pid=${{pid%/maps}}
    case "$own" in *" $pid "*) continue ;; esac
    awk -v ino="${{2##*:}}" -v p="$1" '$5 == ino && substr($0, length($0) - length(p) + 1) == p {{ f = 1 }} END {{ exit !f }}' "$maps" 2>/dev/null || continue
    [ "$(stat -L -c %d:%i -- "/proc/$pid/exe" 2>/dev/null)" = "$2" ] && continue
    unit=$(sed -n 's#^.*/\\([^/]*\\.service\\)$#\\1#p' "/proc/$pid/cgroup" 2>/dev/null | head -n 1)
    [ "$3" != - ] && [ "$unit" = "$3" ] && continue
    comm=$(head -n 1 "/proc/$pid/comm" 2>/dev/null | tr -c 'A-Za-z0-9._@:\\n-' '_' | cut -c1-32)
    who="$who, $comm[$pid]${{unit:+ in $unit}}"
    n=$((n + 1)); [ "$n" -ge 3 ] && break
  done
  printf '%s' "${{who#, }}"
}}
named_in() {{  # <path>: config files under /etc that name a shared library a service may load at its next
  # start: by its path or file name on any line; by its bare name (pg_sysmon for pg_sysmon.so) only on a
  # line that loads something, in a config whose path shares a folder name with the library's (postgresql
  # for /usr/lib/postgresql/16/lib), so a planted library cannot borrow a stock config's common word.
  # Comments aside; PAM and ld.so.preload are judged elsewhere. Here-strings, not pipes into grep -q:
  # under pipefail a grep that stops early would read as no match
  base=${{1##*/}}
  case "$base" in *.so|*.so.[0-9]*) ;; *) return 0 ;; esac
  stem=${{base%%.so*}}
  [ -n "$stem" ] || return 0
  dirs=$(printf '%s\\n' "${{1%/*}}" | tr '/' '\\n' | grep -vxE '|usr|lib|lib32|lib64|libx32|local|share|opt|[a-z0-9_]+-linux-gnu[a-z0-9_]*|[0-9.]+|modules?|plugins?|extensions?|security|s?bin')
  grep -rIlF --exclude-dir=pam.d -- "$stem" /etc 2>/dev/null | head -n 500 | {{
    n=0
    while IFS= read -r f; do
      [ "$f" = /etc/ld.so.preload ] && continue
      lines=$(grep -vE '^[[:space:]]*[#;]' -- "$f" 2>/dev/null)
      if ! grep -qF -- "$1" <<<"$lines" && ! grep -qwF -- "$base" <<<"$lines"; then
        words=$(printf '%s\\n' "$f" | tr '/.' '\\n\\n'); shared=no
        for d in $dirs; do grep -qxF -- "$d" <<<"$words" && shared=yes; done
        [ "$shared" = yes ] || continue
        loads=$(grep -wF -- "$stem" <<<"$lines")
        grep -qiE 'load|module|librar|extension|plugin' <<<"$loads" || continue
      fi
      printf '%s ' "$f"
      n=$((n + 1)); [ "$n" -ge 3 ] && break
    done
  }}
}}
restarted() {{  # <unit>: restarted, and still running a few seconds later as the same process: systemd
  # calls a simple service active once it has forked, so one that then dies, or that it keeps restarting,
  # is not running again (SETTLE seconds, default 5)
  local i=0 state pid restarts settle="${{SETTLE:-5}}"
  case "$settle" in ''|*[!0-9]*) settle=5 ;; esac
  systemctl try-restart -- "$1" 2>/dev/null || return 1
  until state=$(systemctl is-active -- "$1" 2>/dev/null); do
    case "$state" in activating|reloading) [ "$i" -lt 30 ] || return 1; sleep 1; i=$((i + 1)) ;; *) return 1 ;; esac
  done
  pid=$(systemctl show -p MainPID --value -- "$1" 2>/dev/null)
  restarts=$(systemctl show -p NRestarts --value -- "$1" 2>/dev/null)
  sleep "$settle"
  [ "$(systemctl is-active -- "$1" 2>/dev/null)" = active ] || return 1
  [ "$(systemctl show -p NRestarts --value -- "$1" 2>/dev/null)" = "$restarts" ] || return 1
  [ "$(systemctl show -p MainPID --value -- "$1" 2>/dev/null)" = "$pid" ]
}}
put() {{  # <new file> <path>: over the path, replacing its name (a link there is replaced, never followed).
  # With SELinux on, the new file first takes the path's label: one from the quarantine folder would
  # keep sudo, sshd or PAM from reading their own files; a path with no file gets the policy's label.
  if command -v selinuxenabled > /dev/null 2>&1 && selinuxenabled; then
    if [ -e "$2" ]; then chcon --reference="$2" -- "$1" || return 1
    else mv -fT -- "$1" "$2" && restorecon -- "$2"; return; fi
  fi
  mv -fT -- "$1" "$2"
}}
"""

SCRIPT_HEAD = (
    """#!/bin/bash
# CrowdSentinel posture host fixes (plan {plan}) for {host}: run as root, once approved.
# Nothing is deleted: files move into {folder}, with their mode and owner kept in its manifest.
set -uo pipefail
umask 077
"""
    + COMMON
    + """for d in {root} "$Q"; do  # root's own folders, never a link
  if [ -L "$d" ] || {{ [ -e "$d" ] && {{ [ ! -d "$d" ] || [ "$(stat -c %u "$d")" != 0 ]; }}; }}; then
    echo "posture: $d is not a folder of root's own; nothing changed" >&2; exit 3
  fi
  install -d -m 0700 -o root -g root "$d"
done
stage() {{  # <n> <base64 bytes> <sha256> <mode> <uid> <gid>: the new bytes in the quarantine folder, as the path's
  printf '%s' "$2" | base64 -d > "$Q/$1.new" 2>/dev/null && [ "$(sha "$Q/$1.new")" = "$3" ] &&
    chown "$5:$6" -- "$Q/$1.new" && chmod "$4" -- "$Q/$1.new"
}}
chmod_if() {{  # <n> <path> <inode> <sha256> <chmod change>
  if [ -d "$2" ] && [ ! -L "$2" ]; then  # a folder: changed from inside it (only ever narrowed)
    inside "$2" "$3" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
    if chmod "$5" .; then mark "$1" "$3"; report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
    cd /; return
  fi
  opened "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  if chmod "$5" "/proc/self/fd/$OPENED"; then mark "$1" "$3"; report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
  closed
}}
stop_running() {{  # <inode>: every process running exactly that file
  for p in /proc/[0-9]*; do
    [ "$(stat -L -c %d:%i "$p/exe" 2>/dev/null)" = "$1" ] && kill -TERM "${{p#/proc/}}" 2>/dev/null
  done; return 0
}}
pam_loaded=  # the device:inode of every module and program a PAM line names, worked out once per run
pam_inodes() {{
  local word d
  [ -n "$pam_loaded" ] && return 0
  pam_loaded=" "
  while read -r word; do  # read, never expanded as a pattern
    case "$word" in
      '') ;;
      /*) pam_loaded="$pam_loaded$(stat -L -c %d:%i -- "$word" 2>/dev/null) " ;;
      *) for d in /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/*-linux-gnu*/security /usr/lib/*-linux-gnu*/security; do
           [ -e "$d/$word" ] && pam_loaded="$pam_loaded$(stat -L -c %d:%i -- "$d/$word" 2>/dev/null) "
         done ;;
    esac
  done <<EOT
$(grep -h -v -E '^[[:space:]]*#' /etc/pam.d/* 2>/dev/null | grep -o -E '[^][[:space:]=]+[.]so|/[^][[:space:]=]+' | sort -u | head -n 1025)
EOT
  [ "$(grep -h -v -E '^[[:space:]]*#' /etc/pam.d/* 2>/dev/null | grep -o -E '[^][[:space:]=]+[.]so|/[^][[:space:]=]+' | sort -u | wc -l)" -le 1024 ] \\
    || pam_loaded=" all "  # more names than posture reads: every file counts as loaded (never moved)
}}
pam_unused() {{  # <name or -> <path>: no PAM line names it now, nor loads that file by any name or link (comments aside)
  local want
  [ "$1" = - ] || ! grep -h -v -E '^[[:space:]]*#' /etc/pam.d/* 2>/dev/null | grep -q -F -- "$1" || return 1
  want=$(stat -L -c %d:%i -- "$2" 2>/dev/null) || return 1
  pam_inodes
  case "$pam_loaded" in *" $want "*|" all ") return 1 ;; esac
  return 0
}}
quarantine() {{  # <n> <path> <inode> <sha256> <unit or -> <exe: stop processes running it, or -> <how: stop shadow -> <pam name or -> <folder device:inode> <service of a drop-in, or -> <1: that service must then run as another user than root, or ->
  local name="./${{2##*/}}"
  pam_unused "$8" "$2" || {{ report "$1" skipped "$2: a PAM line still loads it"; return; }}
  inside "$(dirname -- "$2")" "$9" || {{ report "$1" skipped "$2: its folder is not the one the plan saw"; return; }}
  same_target "$name" "$3" "$4" || {{ cd /; report "$1" skipped "$2 changed since the plan"; return; }}
  local users; users=$(loaded_by "$2" "$3" "$5")  # moved now, that service would not start again
  [ -z "$users" ] || {{ cd /; report "$1" skipped "$2: still loaded by $users: change what loads it first"; return; }}
  users=$(named_in "$2")  # nor one a service is set to load at its next start
  [ -z "$users" ] || {{ cd /; report "$1" skipped "$2: named in $users: change that first"; return; }}
  if [ "$5" != - ] && [ "$7" = stop ]; then systemctl stop -- "$5" 2>/dev/null; systemctl disable -- "$5" 2>/dev/null; fi
  case "$2" in */systemd/*) reload=1 ;; esac  # a unit or its drop-in: systemd reads them again
  [ "$6" = exe ] && stop_running "$3"
  printf '%s|%s\\n' "$2" "$(stat -c '%a|%u|%g' -- "$name" 2>/dev/null)" >> "$Q/manifest"
  if ! mv -fT -- "$name" "$Q/$1"; then cd /; failed=1; report "$1" failed "$2"; return; fi
  if [ "$(id_of "$Q/$1")" != "$3" ]; then  # another file took its name meanwhile: it goes back untouched
    mv -fT -- "$Q/$1" "$name"; cd /; failed=1; report "$1" failed "$2: not the file the plan saw; put back"; return
  fi
  local svc="${{10:--}}" one bad="" root=""  # the services (comma-separated) a drop-in or an /etc copy moved to root
  if [ "$svc" != - ]; then  # only a restart drops it; a service that will not run without it gets it back
    systemctl daemon-reload; reload=0
    for one in ${{svc//,/ }}; do
      systemctl is-active --quiet -- "$one" && ! restarted "$one" && bad="$bad $one"
    done
    if [ -n "$bad" ]; then
      mv -fT -- "$Q/$1" "$name"; systemctl daemon-reload; cd /
      # with the file back: what was running and would not run without it is started again (try-restart
      # leaves a service that just failed stopped); the others pick the file up again
      for one in ${{svc//,/ }}; do
        case " $bad " in  # its failed starts may have hit systemd's start limit: cleared, so it may start
          *" $one "*) systemctl reset-failed -- "$one" 2>/dev/null; systemctl restart -- "$one" 2>/dev/null ;;
          *) systemctl try-restart -- "$one" 2>/dev/null ;;
        esac
      done
      failed=1; report "$1" failed "$2:$bad did not run again without it; put back"; return
    fi
  fi
  cd /
  [ -L "$Q/$1" ] || chmod 000 "$Q/$1"
  mark "$1" "$3"
  if [ "${{11:--}}" = 1 ]; then for one in ${{svc//,/ }}; do [ "$(main_uid "$one")" = 0 ] && root="$root $one"; done; fi
  if [ -n "$root" ]; then
    failed=1; report "$1" failed "$2 moved, but$root still runs as root: something else makes it (the undo puts it back)"
  else report "$1" done "$2"; fi
  if [ "$svc" = - ] && [ "$5" != - ] && [ "$7" = shadow ]; then  # the packaged unit of that name runs again, as it shipped
    systemctl daemon-reload; reload=0; systemctl try-restart -- "$5" 2>/dev/null
  fi
  local preload="${{PRELOAD:-/etc/ld.so.preload}}"  # a quarantined library the loader still preloads would
  if [ -f "$preload" ] && grep -qFx -- "$2" "$preload"; then  # leave ld.so erroring on every command: scrub the line
    grep -vFx -- "$2" "$preload" > "$Q/$1.preload.tmp" || true  # grep -v exits 1 when it keeps no line: not an error
    cat "$Q/$1.preload.tmp" > "$preload" && printf '%s\\n' "$2" > "$Q/$1.preload"  # remember just the line to put back
    rm -f "$Q/$1.preload.tmp"
  fi
  return 0
}}
same_target() {{  # <path> <inode> <sha256>: a link is judged as itself, a file by its content too
  [ "$(id_of "$1")" = "$2" ] || return 1
  [ -L "$1" ] || [ "$3" = - ] || {{ opened "$1" "$2" "$3" && closed; }}
}}
restore_pkg() {{  # <n> <path> <inode> <sha256> <dpkg|rpm> <package> <mode>: the package's own file back
  opened "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  cat "/proc/self/fd/$OPENED" > "$Q/$1" && chmod 000 "$Q/$1" || {{ closed; failed=1; report "$1" failed "$2: no copy kept"; return; }}
  closed
  stat -c '%n|%a|%u|%g' -- "$2" >> "$Q/manifest" 2>/dev/null
  case "$2" in  # a configuration file is put back only when it is missing: moved aside (the copy is kept)
    /etc/*) mv -fT -- "$2" "$Q/$1.aside" || {{ failed=1; report "$1" failed "$2: not moved aside"; return; }} ;;
  esac
  if [ "$5" = dpkg ]; then
    ver=$(dpkg-query -W -f='${{Version}}' -- "$6" 2>/dev/null)
    DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y -q -o Dpkg::Options::=--force-confmiss \\
      -o Dpkg::Options::=--force-confold "$6=$ver" > "$Q/$1.log" 2>&1  # the installed version first
    rc=$?; how=installed
    if grep -q -E 'cannot be downloaded|Version .* was not found' "$Q/$1.log"; then  # no longer offered (apt says
      # so and may still exit 0):
      DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -q -o Dpkg::Options::=--force-confmiss \\
        -o Dpkg::Options::=--force-confold "$6" >> "$Q/$1.log" 2>&1  # the version apt offers (the plan says so)
      rc=$?; how=upgraded
    fi
  else
    dnf reinstall -y -q "$6" > "$Q/$1.log" 2>&1; rc=$?; how=installed
    if [ "$rc" -ne 0 ]; then dnf upgrade -y -q "$6" >> "$Q/$1.log" 2>&1; rc=$?; how=upgraded; fi
  fi
  if [ "$rc" -ne 0 ] || [ ! -e "$2" ] || [ "$(sha "$2")" = "$4" ]; then
    [ -e "$2" ] || {{ [ -e "$Q/$1.aside" ] && mv -fT -- "$Q/$1.aside" "$2"; }}
    failed=1; report "$1" failed "$2: $6 could not be reinstalled (see $Q/$1.log)"; return
  fi
  if [ "$how" = upgraded ]; then mark "$1" "upgraded"; else mark "$1" "$(sha "$2")"; fi; report "$1" done "$2"
}}
edit_file() {{  # <n> <path> <inode> <sha256> <new sha256> <check: none visudo sshd> <base64 of the new bytes> <mode> <uid> <gid>
  opened "$2" "$3" "$4" || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  cat "/proc/self/fd/$OPENED" > "$Q/$1" || {{ closed; failed=1; report "$1" failed "$2: no copy kept"; return; }}
  closed
  stage "$1" "$7" "$5" "$8" "$9" "${{10}}" || {{ failed=1; report "$1" failed "$2: the new content did not decode"; return; }}
  case "$6" in
    visudo) visudo -cqf "$Q/$1.new" > /dev/null 2>&1 || {{ failed=1; report "$1" failed "$2: visudo refuses it"; return; }} ;;
    sshd) sshd -t -f "$Q/$1.new" > /dev/null 2>&1 || {{ failed=1; report "$1" failed "$2: sshd -t refuses it"; return; }} ;;
  esac
  stat -c '%n|%a|%u|%g' -- "$2" >> "$Q/manifest" 2>/dev/null
  put "$Q/$1.new" "$2" || {{ failed=1; report "$1" failed "$2"; return; }}
  case "$6" in  # the whole policy as the service reads it now; the old bytes back if it refuses
    visudo) if ! visudo -cq > /dev/null 2>&1; then back_now "$1" "$2" "$8" "$9" "${{10}}"; failed=1; report "$1" failed "$2: sudo refused the policy; restored"; return; fi ;;
    sshd) if ! sshd -t > /dev/null 2>&1; then back_now "$1" "$2" "$8" "$9" "${{10}}"; failed=1; report "$1" failed "$2: sshd refused; restored"; return; fi
          systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true ;;
  esac
  case "$2" in /var/spool/cron/*) touch -- "$(dirname -- "$2")" ;; esac
  mark "$1" "$5"; report "$1" done "$2"
}}
back_now() {{  # <n> <path> <mode> <uid> <gid>: the kept old bytes back at once (a refused edit)
  cp -- "$Q/$1" "$Q/$1.back" && chown "$4:$5" -- "$Q/$1.back" && chmod "$3" -- "$Q/$1.back" && put "$Q/$1.back" "$2"
}}
lock_account() {{  # <n> <account> <uid>
  [ "$(id -u -- "$2" 2>/dev/null)" = "$3" ] || {{ report "$1" skipped "$2 is not the account the plan saw"; return; }}
  if usermod -L -- "$2" && usermod -e 1 -- "$2"; then mark "$1" "$3"; report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
as_file() {{  # <new file> <file>: the new file gets the file's owner and mode (put gives it the label)
  chown --reference="$2" -- "$1" && chmod --reference="$2" -- "$1"
}}
aside_lines() {{  # <n> <file> <account>: that account's lines kept in $Q, the file without them put in its place
  local kept="$Q/$1.${{2##*/}}"
  awk -F: -v u="$3" '$1 == u' "$2" > "$kept" && awk -F: -v u="$3" '$1 != u' "$2" > "$kept.new" &&
    as_file "$kept.new" "$2" && put "$kept.new" "$2"
}}
remove_uid0() {{  # <n> <account>: an extra user id 0 account out of the password files (userdel refuses:
  # root's own processes run as its user id); its lines are kept for the undo, its home and groups stay
  [ "$2" != root ] && [ "$(awk -F: -v u="$2" '$1 == u {{print $3; exit}}' /etc/passwd)" = 0 ] ||
    {{ report "$1" skipped "$2 is not an extra user id 0 account now"; return; }}
  [ "$(awk -F: -v u="$2" '$1 == u' /etc/passwd | wc -l)" = 1 ] ||  # a second line may be a real account's
    {{ report "$1" skipped "$2 is on more than one line of /etc/passwd: left to a person"; return; }}
  aside_lines "$1" /etc/passwd "$2" || {{ failed=1; report "$1" failed "$2"; return; }}
  mark "$1" removed  # from here the undo has a line to put back, even if /etc/shadow fails next
  if [ ! -e /etc/shadow ] || aside_lines "$1" /etc/shadow "$2"; then report "$1" done "$2"
  else failed=1; report "$1" failed "$2 (/etc/shadow)"; fi
}}
main_uid() {{  # <unit>: the user id its main process runs as, or nothing
  local pid; pid=$(systemctl show -p MainPID --value -- "$1" 2>/dev/null)
  [ -n "$pid" ] && [ "$pid" != 0 ] && awk '/^Uid:/ {{print $2; exit}}' "/proc/$pid/status" 2>/dev/null
}}
restart_unit() {{  # <n> <unit>: a service still running as root from before its user was changed back
  [ "$(main_uid "$2")" = 0 ] || {{ report "$1" skipped "$2 no longer runs as root"; return; }}
  if restarted "$2" && [ -n "$(main_uid "$2")" ] && [ "$(main_uid "$2")" != 0 ]; then
    mark "$1" restarted; report "$1" done "$2"
  else failed=1; report "$1" failed "$2: still not running as its package's user after the restart"; fi
}}
primary_group() {{  # <n> <account> <old gid> <new gid>
  [ "$(id -g -- "$2" 2>/dev/null)" = "$3" ] || {{ report "$1" skipped "$2's primary group changed since the plan"; return; }}
  if usermod -g "$4" -- "$2"; then mark "$1" "$4"; report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
leave_group() {{  # <n> <account> <group> <member: yes no> <primary gid to change, or -> <new gid>
  [ "$4" = no ] || gpasswd -d "$2" "$3" > /dev/null || {{ failed=1; report "$1" failed "$2 in $3"; return; }}
  if [ "$5" != - ]; then primary_group "$1" "$2" "$5" "$6"; else mark "$1" "$3"; report "$1" done "$2 in $3"; fi
}}
drop_caps() {{  # <n> <path> <inode> <sha256>: setcap takes no descriptor (it refuses /proc/self/fd/N), so the
  # file is named from inside its folder, checked to be the planned one just before
  local name="./${{2##*/}}"
  cd -P -- "$(dirname -- "$2")" 2>/dev/null || {{ report "$1" skipped "$2 changed since the plan"; return; }}
  opened "$name" "$3" "$4" || {{ cd /; report "$1" skipped "$2 changed since the plan"; return; }}
  closed
  if setcap -r "$name"; then mark "$1" "$3"; report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
  cd /
}}
stop_listener() {{  # <n> <port> <program>: the processes of exactly that program listening there
  stopped=0
  for pid in $(ss -Hlnpt "( sport = :$2 )" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$3" ] && kill -TERM "$pid" 2>/dev/null && stopped=1
  done
  report "$1" done "$3 on tcp/$2 (stopped: $stopped)"
}}
disable_unit() {{  # <n> <unit>
  if systemctl disable --now -- "$2" > /dev/null 2>&1; then mark "$1" "$2"; report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
"""
)

SCRIPT_TAIL = """
[ "$reload" = 0 ] || systemctl daemon-reload
[ "$failed" = 0 ] || {{ echo "posture: some fixes failed" >&2; exit 1; }}
echo "posture: host fixes done"
"""

UNDO_HEAD = (
    """#!/bin/bash
# CrowdSentinel posture: undo of the host fixes of plan {plan} for {host}, run as root once approved.
# Each step acts only when the fix recorded it as done, on the very file the fix left.
set -uo pipefail
umask 077
"""
    + COMMON
    + """[ -d "$Q" ] && [ ! -L "$Q" ] && [ "$(stat -c %u "$Q")" = 0 ] || {{ echo "posture: no fix of this plan was kept here" >&2; exit 3; }}
left() {{ grep "^$1|" "$Q/done" 2>/dev/null | tail -n 1 | cut -d'|' -f2-; }}  # what the fix left, or nothing
ours() {{  # <n> <path>: the fix did this step, and the path is still the file it left
  local was; was=$(left "$1"); [ -n "$was" ] && [ "$(id_of "$2")" = "$was" ]
}}
mode_back() {{  # <n> <path> <mode>
  ours "$1" "$2" || {{ report "$1" skipped "$2 is not what the fix left"; return; }}
  if [ -d "$2" ] && [ ! -L "$2" ]; then
    root_only "$2" || {{ report "$1" skipped "$2: another account may write a folder above it: set its mode by hand"; return; }}
    inside "$2" "$(left "$1")" || {{ report "$1" skipped "$2 is not what the fix left"; return; }}
    if chmod "$3" .; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi; cd /; return
  fi
  root_only "$2" || {{ report "$1" skipped "$2: another account may write a folder above it: set its mode by hand"; return; }}
  opened "$2" "$(left "$1")" - || {{ report "$1" skipped "$2 is not what the fix left"; return; }}
  if chmod "$3" "/proc/self/fd/$OPENED"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
  closed
}}
mode_back_rewritten() {{  # <n> <path> <mode>: a file a later step had root write anew (usermod rewrites
  # /etc/passwd): only under folders no other account may write, where no one but root replaces it
  [ -n "$(left "$1")" ] && [ -f "$2" ] && [ ! -L "$2" ] || {{ report "$1" skipped "$2 is not what the fix left"; return; }}
  root_only "$2" || {{ report "$1" skipped "$2: another account may write a folder above it: set its mode by hand"; return; }}
  opened "$2" "$(id_of "$2")" - || {{ report "$1" skipped "$2 is not what the fix left"; return; }}
  if chmod "$3" "/proc/self/fd/$OPENED"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
  closed
}}
put_back() {{  # <n> <path> <mode> <uid> <gid> <unit or -> <enabled> <active> <folder device:inode> <how: stop shadow> <service of a drop-in, or ->
  local name="./${{2##*/}}"
  [ -n "$(left "$1")" ] && {{ [ -e "$Q/$1" ] || [ -L "$Q/$1" ]; }} || {{ report "$1" skipped "nothing in quarantine for $2"; return; }}
  [ "$(id_of "$Q/$1")" = "$(left "$1")" ] || {{ report "$1" skipped "$2: the kept file is not the one the fix moved"; return; }}
  inside "$(dirname -- "$2")" "$9" || {{ report "$1" skipped "$2: its folder is not the one the fix left"; return; }}
  if [ -e "$name" ] || [ -L "$name" ]; then cd /; report "$1" skipped "something is at $2 again"; return; fi
  [ -L "$Q/$1" ] || {{ chown "$4:$5" -- "$Q/$1" && chmod "$3" -- "$Q/$1"; }} || {{ cd /; failed=1; report "$1" failed "$2"; return; }}
  if mv -fT -- "$Q/$1" "$name"; then cd /; report "$1" done "$2"; else cd /; failed=1; report "$1" failed "$2"; return; fi
  if [ "${{11:--}}" != - ]; then  # the drop-in in effect again
    systemctl daemon-reload
    local one; for one in ${{11//,/ }}; do systemctl is-active --quiet -- "$one" && systemctl try-restart -- "$one" 2>/dev/null; done
  fi
  if [ -f "$Q/$1.preload" ]; then  # add back only the one line this step scrubbed; never rewrite the whole file
    local preload="${{PRELOAD:-/etc/ld.so.preload}}" line; line=$(cat "$Q/$1.preload")
    [ -z "$line" ] || {{ [ -e "$preload" ] && grep -qFx -- "$line" "$preload"; }} || printf '%s\\n' "$line" >> "$preload"
  fi
  if [ "$6" != - ] && [ "${{10:-stop}}" = shadow ]; then  # the admin's unit over the packaged one, in effect again
    systemctl daemon-reload; systemctl try-restart -- "$6" 2>/dev/null; return 0
  fi
  if [ "$6" != - ]; then
    systemctl daemon-reload; reload=1
    [ "$7" = enabled ] && systemctl enable -- "$6"
    [ "$8" = active ] && systemctl start -- "$6"
  fi
  return 0
}}
content_back() {{  # <n> <path> <mode> <uid> <gid>: the kept bytes back, over the very content the fix left
  local was; was=$(left "$1")
  [ -n "$was" ] && [ -e "$Q/$1" ] || {{ report "$1" skipped "the fix did not change $2"; return; }}
  [ "$was" != upgraded ] || {{ report "$1" skipped "$2: its package was upgraded to put it back; the old bytes are kept in $Q/$1, never written over the newer package"; return; }}
  [ -f "$2" ] && [ ! -L "$2" ] && [ "$(sha "$2")" = "$was" ] || {{ report "$1" skipped "$2 changed since the fix"; return; }}
  cp -- "$Q/$1" "$Q/$1.back" && chown "$4:$5" -- "$Q/$1.back" && chmod "$3" -- "$Q/$1.back" && put "$Q/$1.back" "$2" \\
    && report "$1" done "$2" || {{ failed=1; report "$1" failed "$2"; }}
  case "$2" in /etc/ssh/sshd_config) systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true ;; esac
}}
unlock_account() {{  # <n> <account> <uid> <was locked: yes no> <expiry date or ->
  [ "$(left "$1")" = "$3" ] && [ "$(id -u -- "$2" 2>/dev/null)" = "$3" ] || {{ report "$1" skipped "$2: not the account the fix locked"; return; }}
  [ "$4" = yes ] || usermod -U -- "$2" || failed=1
  if [ "$5" = - ]; then usermod -e '' -- "$2" || failed=1; else usermod -e "$5" -- "$2" || failed=1; fi
  report "$1" done "$2"
}}
lines_back() {{  # <n> <file> <account>: the lines the fix kept aside appended back, owner, mode and label
  # kept; a file that has the account again (an earlier undo, or a person) is left as it is
  local kept="$Q/$1.${{2##*/}}"
  [ -s "$kept" ] && [ -z "$(awk -F: -v u="$3" '$1 == u' "$2")" ] || return 0
  cat -- "$2" "$kept" > "$kept.back" || return 1
  chown --reference="$2" -- "$kept.back" && chmod --reference="$2" -- "$kept.back" && put "$kept.back" "$2" && BACK=yes
}}
uid0_back() {{  # <n> <account>: each password file on its own, so an undo cut short finishes when run again
  [ "$(left "$1")" = removed ] || {{ report "$1" skipped "the fix did not remove $2"; return; }}
  BACK=no
  if lines_back "$1" /etc/passwd "$2" && {{ [ ! -e /etc/shadow ] || lines_back "$1" /etc/shadow "$2"; }}; then
    if [ "$BACK" = yes ]; then report "$1" done "$2"; else report "$1" skipped "$2 is back already"; fi
  else failed=1; report "$1" failed "$2"; fi
}}
group_back() {{  # <n> <account> <gid>
  [ -n "$(left "$1")" ] && [ "$(id -g -- "$2" 2>/dev/null)" = "$(left "$1")" ] || {{ report "$1" skipped "$2: not as the fix left it"; return; }}
  if usermod -g "$3" -- "$2"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
}}
join_back() {{  # <n> <account> <group> <was member: yes no> <old primary gid, or ->
  [ -n "$(left "$1")" ] || {{ report "$1" skipped "the fix did not change $2"; return; }}
  [ "$4" = no ] || gpasswd -a "$2" "$3" > /dev/null || failed=1
  [ "$5" = - ] || usermod -g "$5" -- "$2" || failed=1
  report "$1" done "$2 in $3"
}}
caps_back() {{  # <n> <path> <capabilities>
  local name="./${{2##*/}}"
  ours "$1" "$2" || {{ report "$1" skipped "$2 is not what the fix left"; return; }}
  root_only "$2" || {{ report "$1" skipped "$2: another account may write a folder above it: set its capabilities by hand"; return; }}
  cd -P -- "$(dirname -- "$2")" 2>/dev/null && opened "$name" "$(left "$1")" - || {{ cd /; report "$1" skipped "$2 is not what the fix left"; return; }}
  closed
  if setcap "$3" "$name"; then report "$1" done "$2"; else failed=1; report "$1" failed "$2"; fi
  cd /
}}
unit_back() {{  # <n> <unit> <enabled> <active>
  [ -n "$(left "$1")" ] || {{ report "$1" skipped "the fix did not change $2"; return; }}
  [ "$3" = enabled ] && {{ systemctl enable -- "$2" > /dev/null 2>&1 || failed=1; }}
  [ "$4" = active ] && {{ systemctl start -- "$2" > /dev/null 2>&1 || failed=1; }}
  report "$1" done "$2"
}}
not_back() {{  # <n> <what>: a stopped process is not started again here
  report "$1" skipped "$2: started again by whatever starts it (its unit or cron line, if put back)"
}}
"""
)

UNDO_TAIL = """
[ "$reload" = 0 ] || systemctl daemon-reload
[ "$failed" = 0 ] || {{ echo "posture: some undos failed" >&2; exit 1; }}
echo "posture: undo done"
"""

ACCOUNT_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow")  # written anew by an account change
CHMOD = {"drop_setid": ("u-s,g-s", None), "drop_world_write": ("o-w", None), "drop_others_write": ("go-w", None),
         "add_sticky": ("+t", None)}  # fmt: skip


def _q(text: Any) -> str:
    return shlex.quote(str(text))


def _lines(n: int, step: dict[str, Any]) -> tuple[str, str]:
    """(the fix line, the undo line) of step number n."""
    op, s = step["op"], step
    owner = f"{_q(s.get('mode'))} {_q(s.get('uid'))} {_q(s.get('gid'))}"
    if op == "chmod":
        return (f"chmod_if {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {s['change']}",
                f"mode_back {n} {_q(s['path'])} {_q(s['mode'])}")  # fmt: skip
    if op == "quarantine":
        return (f"quarantine {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {_q(s['unit'])} {s['running']} "
                f"{s.get('how', 'stop')} {_q(s.get('pam') or '-')} {_q(s.get('folder') or '-')} {_q(s.get('restart') or '-')} {'1' if s.get('not_root') else '-'}",
                f"put_back {n} {_q(s['path'])} {owner} {_q(s['unit'])} {_q(s['enabled'])} {_q(s['active'])} "
                f"{_q(s.get('folder') or '-')} {s.get('how', 'stop')} {_q(s.get('restart') or '-')}")  # fmt: skip
    if op == "restore_pkg":
        return (f"restore_pkg {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {s['manager']} {_q(s['package'])} "
                f"{_q(s['mode'])}", f"content_back {n} {_q(s['path'])} {owner}")  # fmt: skip
    if op == "edit":
        return (f"edit_file {n} {_q(s['path'])} {_q(s['inode'])} {_q(s['sha256'])} {_q(s['new_sha256'])} {s['check']} "
                f"{_q(s['new_base64'])} {owner}", f"content_back {n} {_q(s['path'])} {owner}")  # fmt: skip
    return _other_lines(n, op, s)


def _other_lines(n: int, op: str, s: dict[str, Any]) -> tuple[str, str]:
    """Accounts, services, capabilities and units."""
    if op == "lock":
        return (f"lock_account {n} {_q(s['account'])} {_q(s['uid'])}",
                f"unlock_account {n} {_q(s['account'])} {_q(s['uid'])} {s['locked']} {_q(s['expiry'])}")  # fmt: skip
    if op == "remove_uid0":
        return f"remove_uid0 {n} {_q(s['account'])}", f"uid0_back {n} {_q(s['account'])}"
    if op == "restart":
        return f"restart_unit {n} {_q(s['unit'])}", f"report {n} skipped {_q(s['unit'] + ': a restart is not undone')}"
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
    accounts = any(step["op"] in ("lock", "remove_uid0", "primary", "leave") for step in steps)  # these rewrite them
    for n, step in enumerate(steps, 1):
        forward, back = _lines(n, step)
        if accounts and step["op"] == "chmod" and step["path"] in ACCOUNT_FILES:
            back = back.replace("mode_back ", "mode_back_rewritten ", 1)
        fix.append(forward + "\n")
        undo.append(back + "\n")
    fix.append(SCRIPT_TAIL.format())
    undo = [undo[0], *reversed(undo[1:]), UNDO_TAIL.format()]
    return "".join(fix), "".join(undo)
