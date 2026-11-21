"""Who can become root: every sudo rule and admin route, judged by effect, never by a name.

Names of accounts, groups and programs are random for every run: no check may depend on one."""

import secrets

import pytest

from src.posture.scanners import privilege


def _name(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4)


def _sudo(*lines: str, path: str = "/etc/sudoers.d/x") -> list:
    return [(path, "0", "440", list(lines))]


def _by(found: list) -> dict[str, list]:
    by: dict[str, list] = {}
    for item in found:
        by.setdefault(item["rule"]["id"], []).append(item)
    return by


def _severities(found: list, rule: str = "triage.sudo_root_rule") -> list[str]:
    return [f["rule"]["severity"] for f in found if f["rule"]["id"] == rule]


class TestEveryRuleToRootIsJudgedByEffect:
    def test_any_program_without_a_password_for_every_account_is_high(self):
        program = f"/usr/bin/{_name()}"
        found = privilege.findings("h", _sudo(f"ALL ALL=(ALL) NOPASSWD: {program}"), "", "")
        (rule,) = _by(found)["triage.sudo_root_rule"]
        assert rule["rule"]["severity"] == "high" and rule["layer"] == "integrity"
        assert program in rule["title"] and "every account" in rule["title"]

    def test_any_program_with_a_password_for_every_account_is_high_too(self):
        found = privilege.findings("h", _sudo(f"ALL ALL=/usr/sbin/{_name()}"), "", "")
        assert _severities(found) == ["high"]

    def test_a_service_account_that_may_become_root_is_high_even_with_a_password(self):
        user = _name("svc")
        passwd = f"{user}:x:{secrets.randbelow(900) + 50}:65534::/var/empty:/usr/sbin/nologin\n"
        found = privilege.findings("h", _sudo(f"{user} ALL=(ALL:ALL) ALL"), passwd, "")
        (rule,) = _by(found)["triage.sudo_root_rule"]
        assert rule["rule"]["severity"] == "high" and "service account" in rule["title"]

    def test_a_person_with_a_password_protected_rule_is_inventory(self):
        user = _name("p")
        passwd = f"{user}:x:{1000 + secrets.randbelow(5000)}:1000::/home/{user}:/bin/bash\n"
        found = privilege.findings("h", _sudo(f"{user} ALL=(root) /usr/bin/{_name()}"), passwd, "")
        (rule,) = _by(found)["triage.sudo_root_rule"]
        assert (rule["rule"]["severity"], rule["layer"]) == ("info", "triage"), "listed, so a new one shows as new"

    @pytest.mark.parametrize(
        "line",
        ["{u} ALL=(ALL) NOPASSWD: ALL # note", "{u}\tALL=(ALL)\tNOPASSWD: ALL", "{u} ALL = (root) NOPASSWD:SETENV: ALL",
         "{u} ALL=(ALL) ALL : ALL=NOPASSWD: /bin/{p}", "{u} ALL=(root) NOPASSWD: /bin/{p}, /sbin/{p}",
         "{u} ALL=(#0) NOPASSWD: /bin/{p}", "{u} ALL=NOPASSWD: /bin/{p}"],
    )  # fmt: skip
    def test_no_password_is_high_in_every_spelling(self, line):
        found = privilege.findings("h", _sudo(line.format(u=_name("u"), p=_name())), "", "")
        assert "high" in _severities(found)

    def test_tags_and_run_as_carry_on_to_the_next_commands(self):
        user = _name("u")
        found = privilege.findings("h", _sudo(f"{user} ALL=(root) NOPASSWD: /bin/{_name()}, /bin/{_name()}"), "", "")
        (rule,) = _by(found)["triage.sudo_root_rule"]
        assert rule["rule"]["severity"] == "high" and rule["title"].count("/bin/") == 2

    @pytest.mark.parametrize("runas", ["({o})", "( :{g})", "(ALL, !root)", "({o}:{g})"])
    def test_rules_that_do_not_run_as_root_are_not_routes_to_root(self, runas):
        line = f"{_name('u')} ALL={runas.format(o=_name('o'), g=_name('g'))} NOPASSWD: /bin/{_name()}"
        assert "triage.sudo_root_rule" not in _by(privilege.findings("h", _sudo(line), "", ""))

    def test_aliases_of_users_run_as_and_commands_are_expanded(self):
        users, cmds, runas, user = _name("U").upper(), _name("C").upper(), _name("R").upper(), _name("u")
        program = f"/opt/{_name()}"
        lines = [f"User_Alias {users} = {user}, {_name('x')}", f"Runas_Alias {runas} = root",
                 f"Cmnd_Alias {cmds} = {program}", f"{users} ALL=({runas}) NOPASSWD: {cmds}"]  # fmt: skip
        found = _by(privilege.findings("h", _sudo(*lines), "", ""))["triage.sudo_root_rule"]
        assert {f["package"]["name"] for f in found} == {user, lines[0].split("= ")[1].split(", ")[1]}
        assert all(program in f["title"] and f["rule"]["severity"] == "high" for f in found)

    def test_root_s_own_rule_and_negated_commands_are_not_findings(self):
        found = privilege.findings(
            "h", _sudo("root ALL=(ALL:ALL) ALL", f"{_name('u')} ALL=(root) !/bin/{_name()}"), "", ""
        )
        assert "triage.sudo_root_rule" not in _by(found)

    def test_includes_outside_sudos_folder_and_no_password_check_are_high(self):
        lines = [f"@include /tmp/{_name()}", "#includedir /etc/sudoers.d", f"Defaults:{_name()} !authenticate"]
        by = _by(privilege.findings("h", _sudo(*lines, path="/etc/sudoers"), "", ""))
        assert len(by["triage.sudo_include"]) == 1 and len(by["triage.sudo_no_authenticate"]) == 1


class TestAdminRoutes:
    def _host(self):
        group, gid = _name("g"), str(3000 + secrets.randbelow(1000))
        person, hidden, service = _name("p"), _name("h"), _name("s")
        passwd = (f"{person}:x:2001:2001::/home/{person}:/bin/bash\n{hidden}:x:2002:{gid}::/home/{hidden}:/bin/bash\n"
                  f"{service}:x:{100 + secrets.randbelow(800)}:65534::/:/usr/sbin/nologin\n")  # fmt: skip
        groups = f"{group}:x:{gid}:{person},{service}\n"
        return group, person, hidden, service, passwd, groups

    def test_admin_groups_come_from_the_rules_and_count_primary_members(self):
        group, person, hidden, service, passwd, groups = self._host()
        found = _by(privilege.findings("h", _sudo(f"%{group} ALL=(ALL:ALL) ALL"), passwd, groups))
        assert [f["package"]["name"] for f in found["triage.admin_primary_group"]] == [hidden]
        assert found["triage.admin_primary_group"][0]["rule"]["severity"] == "high"
        assert [f["package"]["name"] for f in found["triage.service_account_admin"]] == [service]
        assert [(f["package"]["name"], f["rule"]["severity"]) for f in found["triage.admin_account"]] == [
            (person, "low")
        ]

    def test_a_group_no_rule_names_is_not_an_admin_group(self):
        group, _person, _hidden, _service, passwd, groups = self._host()
        found = _by(privilege.findings("h", _sudo(f"{_name('u')} ALL=(root) /bin/{_name()}"), passwd, groups))
        assert "triage.admin_primary_group" not in found and "triage.admin_account" not in found

    def test_a_group_named_by_its_id_is_an_admin_group_too(self):
        group, _person, hidden, _service, passwd, groups = self._host()
        gid = groups.split(":")[2]
        found = _by(privilege.findings("h", _sudo(f"%#{gid} ALL=(ALL) ALL"), passwd, groups))
        assert [f["package"]["name"] for f in found["triage.admin_primary_group"]] == [hidden]

    def test_without_readable_sudo_files_the_distributions_admin_groups_still_count(self):
        user = _name("p")
        found = privilege.findings("h", [("/etc/sudoers", "0", "440", None)], f"{user}:x:2001:27::/h:/bin/bash\n",
                                   "sudo:x:27:\n")  # fmt: skip
        assert [f["package"]["name"] for f in _by(found)["triage.admin_primary_group"]] == [user]


def test_posture_s_own_rules_are_named_as_such_and_nothing_else_is_excused():
    own = {
        "/etc/sudoers.d/posture-patch-file": ("patcher", "patch"),
        "/etc/sudoers.d/posture-scan-file": ("scanner", "scan"),
    }
    lines_patch = ["patcher ALL=(ALL) NOPASSWD: ALL", f"{_name('u')} ALL=(ALL) NOPASSWD: ALL"]
    lines_scan = ["scanner ALL=(root) NOPASSWD: /usr/bin/oscap xccdf eval --progress --profile p /x.xml",
                  f"scanner ALL=(root) NOPASSWD: /bin/{_name()}"]  # fmt: skip
    listed = [("/etc/sudoers.d/posture-patch-file", "0", "440", lines_patch),
              ("/etc/sudoers.d/posture-scan-file", "0", "440", lines_scan)]  # fmt: skip
    found = _by(privilege.findings("h", listed, "", "", own))["triage.sudo_root_rule"]
    own_rules = [f for f in found if f["title"].startswith("posture's own")]
    assert len(own_rules) == 2 and all(f["rule"]["severity"] == "info" for f in own_rules)
    assert sorted(f["rule"]["severity"] for f in found if f not in own_rules) == ["high", "high"]


def test_alias_loops_and_huge_lists_are_bounded():
    lines = ["User_Alias A = B", "User_Alias B = A", "A ALL=(ALL) NOPASSWD: ALL",
             "Cmnd_Alias BIG = " + ", ".join(f"/bin/x{i}" for i in range(10_000)), "u ALL=(ALL) NOPASSWD: BIG"]  # fmt: skip
    found = privilege.findings("h", _sudo(*lines), "", "")
    assert len(found) < 50 and len(max((f["title"] for f in found), key=len)) <= 300
