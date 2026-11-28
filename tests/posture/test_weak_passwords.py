"""Weak/empty password-hash detection (src/posture/scanners/triage.py `passwords`): names the
account, reads the hash field the way crypt(3)/pam_unix read it, and never flags a locked account or
one that cannot log in interactively."""

from __future__ import annotations

from src.posture.scanners import triage

# a login account and a daemon account, same homes/uids are irrelevant here
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "alice:x:1000:1000::/home/alice:/bin/bash\n"
    "svc:x:999:999::/var/lib/svc:/usr/sbin/nologin\n"
    "backup:x:34:34::/var/backups:/usr/sbin/nologin\n"
)

# hashes (not real secrets): a bcrypt, a sha512, a yescrypt, an MD5, a DES, an empty, a locked
BCRYPT = "$2b$10$abcdefghijklmnopqrstuuWd? ".strip()[:60] or "$2b$10$" + "a" * 53
SHA512 = "$6$" + "s" * 10 + "$" + "h" * 86
YESCRYPT = "$y$j9T$" + "a" * 20 + "$" + "b" * 43
MD5 = "$1$" + "s" * 8 + "$" + "h" * 22
DES = "ab8R9xZq0pL2."  # 13 chars, no '$'
LOCKED = "!$6$" + "s" * 10 + "$" + "h" * 86


def _rules(found):
    out = {}
    for f in found:
        out.setdefault(f["rule"]["id"], []).append(f["package"]["name"])
    return out


def test_empty_password_on_a_login_account_is_critical_and_named():
    shadow = "alice::20000:0:99999:7:::\n"
    found = triage.passwords("h", shadow, PASSWD)
    rules = _rules(found)
    assert rules == {"triage.account_no_password": ["alice"]}
    assert found[0]["rule"]["severity"] == "critical"
    assert found[0]["layer"] == "integrity"
    assert "no password" in found[0]["title"]


def test_des_and_md5_hashes_are_flagged_high_and_name_the_scheme():
    shadow = f"alice:{DES}:20000:0:99999:7:::\nroot:{MD5}:20000:0:99999:7:::\n"
    found = triage.passwords("h", shadow, PASSWD)
    rules = _rules(found)
    assert set(rules["triage.weak_password_hash"]) == {"alice", "root"}
    assert all(f["rule"]["severity"] == "high" for f in found)
    schemes = {f["package"]["name"]: f["title"] for f in found}
    assert "DES" in schemes["alice"] and "MD5" in schemes["root"]


def test_sound_hashes_and_locked_accounts_are_not_flagged():
    shadow = (
        f"alice:{SHA512}:1::::::\n"
        f"root:{YESCRYPT}:1::::::\n"
        f"backup:{DES}:1::::::\n"          # DES but a nologin shell: no interactive login
        "svc::1::::::\n"                   # empty but nologin shell
        f"daemonx:{LOCKED}:1::::::\n"      # locked (leading !)
    )
    # a bcrypt account too
    shadow += "bob:$2b$10$" + "a" * 53 + ":1::::::\n"
    passwd = PASSWD + "bob:x:1001:1001::/home/bob:/bin/bash\n"
    found = triage.passwords("h", shadow, passwd)
    assert found == [], [f["title"] for f in found]


def test_locked_markers_star_and_bang_bang_are_not_a_password():
    for marker in ("*", "!", "!!", "*LK*", "!$6$abc$def"):
        assert triage._hash_weakness(marker) is None, marker


def test_an_account_missing_from_passwd_is_skipped():
    # a shadow line with no matching passwd entry (its shell is unknown): not flagged
    found = triage.passwords("h", "ghost::1::::::\n", PASSWD)
    assert found == []


def test_an_empty_shell_field_is_a_login_shell():
    # passwd(5): an empty 7th field defaults to /bin/sh, so the account can log in
    passwd = "alice:x:1000:1000::/home/alice:\n"
    found = triage.passwords("h", "alice::20000:0:99999:7:::\n", passwd)
    assert [f["rule"]["id"] for f in found] == ["triage.account_no_password"]


def test_passwords_gap_fires_when_shadow_does_not_cover_login_accounts():
    # a non-root getent shadow can exit 0 yet return only a service account: coverage, not rc, decides
    assert triage.passwords_gap("earlyoom:!:1::::::\n", PASSWD) is not None
    assert "root-level scan" in triage.passwords_gap("", PASSWD)
    # every login account present -> complete
    full = "".join(f"{u}:$6$x$h:1::::::\n" for u in ("root", "alice"))
    assert triage.passwords_gap(full, PASSWD) is None


def test_unknown_scheme_is_left_alone():
    assert triage._hash_weakness("$argon2id$v=19$m=65536") is None
    assert triage._hash_weakness("$2y$10$" + "a" * 53) is None


# --- fix and guidance wiring -------------------------------------------------
from src.posture.remediation import guidance, linux_fixes  # noqa: E402


def _finding(rule_id, name):
    return {"rule": {"id": rule_id, "severity": "high"}, "package": {"name": name, "version": ""},
            "host": {"name": "h1"},
            "posture": {"fingerprint": "f" * 64, "layer": "integrity", "state": "open",
                        "sources": [{"scanner": "posture-triage-passwords"}]}}  # fmt: skip


def test_empty_password_finding_gets_an_auto_lock_fix():
    action, why = linux_fixes.action(_finding("triage.account_no_password", "alice"))
    assert why is None and action is not None
    assert action["action"] == "lock_account" and action["account"] == "alice"


def test_weak_hash_finding_is_guidance_only_with_the_expire_command():
    # posture plans no auto-fix for a weak hash (it will not choose a password)
    action, _why = linux_fixes.action(_finding("triage.weak_password_hash", "alice"))
    assert action is None
    change, commands, _layer, why = guidance._route(_finding("triage.weak_password_hash", "alice"))
    assert "chage -d 0 -- alice" in commands[0]
    assert "password" in change.lower() and why and "expire" in why.lower()


def test_an_odd_account_name_is_left_to_a_person():
    action, why = linux_fixes.action(_finding("triage.account_no_password", "not a name!"))
    assert action is None and why
