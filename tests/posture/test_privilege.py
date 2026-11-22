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
    own = {"patch": "patcher", "scan": "scanner"}
    exact = ("/usr/bin/oscap xccdf eval --progress --profile xccdf_org.ssgproject.content_profile_cis_level2_server "
             "/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml")  # fmt: skip
    lines = ["patcher ALL=(root) NOPASSWD: ALL", f"scanner ALL=(root) NOPASSWD: {exact}",
             "scanner ALL=(root) NOPASSWD: /usr/bin/oscap xccdf eval *",
             "scanner ALL=(root) NOPASSWD: /usr/bin/oscap xccdf eval --remediate --profile x /tmp/e.xml",
             f"{_name('u')} ALL=(ALL) NOPASSWD: ALL"]  # fmt: skip
    found = _by(privilege.findings("h", _sudo(*lines), "", "", own))["triage.sudo_root_rule"]
    named = sorted(f["title"].split(":")[0] for f in found if f["title"].startswith("posture's own"))
    assert named == ["posture's own patch account", "posture's own scan account"]
    assert sorted(f["rule"]["severity"] for f in found if not f["title"].startswith("posture's own")) == ["high"] * 3


def test_alias_loops_and_huge_lists_are_bounded():
    lines = ["User_Alias A = B", "User_Alias B = A", "A ALL=(ALL) NOPASSWD: ALL",
             "Cmnd_Alias BIG = " + ", ".join(f"/bin/x{i}" for i in range(10_000)), "u ALL=(ALL) NOPASSWD: BIG"]  # fmt: skip
    found = privilege.findings("h", _sudo(*lines), "", "")
    assert len(found) < 50 and len(max((f["title"] for f in found), key=len)) <= 300


def _policy(tmp_path, text: str) -> str:
    """sudo's own reading of `text` (the controller's cvtsudoers), as the collector gets it from a host."""
    import shutil
    import subprocess

    if not shutil.which("cvtsudoers"):
        pytest.skip("needs sudo's cvtsudoers")
    path = tmp_path / "sudoers"
    path.write_text(text)
    out = subprocess.run(["cvtsudoers", "-f", "json", "-e", str(path)], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return out.stdout


class TestSudosOwnReading:
    """The corners a second reader of sudo's grammar got wrong: judged from sudo's own reading."""

    @pytest.mark.parametrize(
        ("text", "who"),
        [("# a note \\\n{u} ALL=(ALL) NOPASSWD: ALL\n", "{u}"),
         ("#{n} ALL=(ALL) NOPASSWD: ALL\n", "#{n}"),
         ("{u} h1 = ({o}) /bin/ls : h2,h3 = (root) NOPASSWD: ALL\n", "{u}"),
         ("{u} ALL=(!root, ALL) NOPASSWD: /bin/{p}\n", "{u}"),
         ("{u} ALL=(Root) NOPASSWD: /bin/{p}\n", "{u}"),
         ("{u} ALL = /bin/echo (, NOPASSWD: ALL\n", "{u}"),
         ('{u} ALL=(ALL) CWD="/a b" NOPASSWD: ALL\n', "{u}"),
         ("{pad}{u} ALL=(ALL) NOPASSWD: ALL\n", "{u}")],
    )  # fmt: skip
    def test_a_rule_sudo_grants_without_a_password_is_high(self, tmp_path, text, who):
        names = {"u": _name("u"), "o": _name("o"), "p": _name(), "n": str(2000 + secrets.randbelow(5000))}
        names["pad"] = ",".join(_name("x") for _ in range(300)) + ","
        policy = _policy(tmp_path, text.format(**names))
        found = _by(privilege.findings("h", _sudo(), "", "", None, policy))["triage.sudo_root_rule"]
        assert "high" in [f["rule"]["severity"] for f in found if f["package"]["name"] == who.format(**names)]
        assert privilege.partial(_sudo(), policy, "", "") is None, "sudo's own reading is complete"

    def test_the_root_group_is_an_admin_group_when_a_rule_names_it(self, tmp_path):
        member = _name("m")
        policy = _policy(tmp_path, "%root ALL=(ALL) NOPASSWD: ALL\n")
        found = _by(privilege.findings("h", _sudo(), f"{member}:x:2001:2001::/h:/bin/bash\n", f"root:x:0:{member}\n",
                                       None, policy))  # fmt: skip
        assert [f["rule"]["severity"] for f in found["triage.sudo_root_rule"]] == ["high"]
        assert [f["package"]["name"] for f in found["triage.admin_account"]] == [member]

    def test_quoted_group_names_are_admin_groups_too(self, tmp_path):
        member, group = _name("m"), f"{_name('g')} admins"
        policy = _policy(tmp_path, f'"%{group}" ALL=(ALL) ALL\n')
        found = _by(privilege.findings("h", _sudo(), f"{member}:x:2001:2001::/h:/bin/bash\n", f"{group}:x:4000:{member}\n",
                                       None, policy))  # fmt: skip
        assert [f["package"]["name"] for f in found["triage.admin_account"]] == [member]


def test_without_sudos_own_reading_nothing_is_retired():
    line = f"{_name('u')} ALL=(ALL) NOPASSWD: ALL"
    assert privilege.partial(_sudo(line), None, "", "") and privilege.partial(_sudo(line), "not json", "", "")
    assert "high" in _severities(privilege.findings("h", _sudo(line), "", "")), "still reported, as far as it can tell"


def test_an_include_that_climbs_out_of_sudos_folder_is_flagged():
    found = privilege.findings("h", _sudo("@include /etc/sudoers.d/../../tmp/x", path="/etc/sudoers"), "", "")
    assert [f["rule"]["id"] for f in found] == ["triage.sudo_include"]


def test_a_change_beyond_the_first_characters_of_a_long_rule_shows_as_new():
    user, programs = _name("u"), [f"/opt/{_name()}/{_name()}" for _ in range(30)]
    first = privilege.findings("h", _sudo(f"{user} ALL=(root) NOPASSWD: {', '.join(programs)}"), "", "")
    second = privilege.findings("h", _sudo(f"{user} ALL=(root) NOPASSWD: {', '.join(programs + ['/bin/sh'])}"), "", "")
    assert first[0]["package"]["version"] != second[0]["package"]["version"]


def test_nested_aliases_cannot_make_the_reading_run_away():
    import time

    lines = [f"Cmnd_Alias A0 = {', '.join(f'/bin/x{i}' for i in range(16))}"]
    lines += [f"Cmnd_Alias A{d} = {', '.join([f'A{d - 1}'] * 16)}" for d in range(1, 8)]
    lines.append("u ALL=(ALL) NOPASSWD: A7")
    start = time.monotonic()
    privilege.findings("h", _sudo(*lines), "", "")
    assert time.monotonic() - start < 2.0


def _json(*specs, defaults=()) -> str:
    import json

    return json.dumps({"Defaults": list(defaults), "User_Specs": list(specs)})


def _cmnd(runas=None, nopasswd=None, commands=("ALL",)) -> dict:
    spec = {"Commands": [{"command": c} for c in commands]}
    if runas is not None:
        spec["runasusers"] = runas
    if nopasswd is not None:
        spec["Options"] = [{"authenticate": not nopasswd}]
    return spec


class TestSudoJsonShapes:
    """cvtsudoers' own keys and shapes (as sudo 1.9 writes them), judged without a second reader."""

    @pytest.mark.parametrize(("users", "who"), [([{"usergid": 27}], "%#27"), ([{"nonunixgid": 5000}], "%:#5000"),
                                                ([{"userid": 1002}], "#1002")])  # fmt: skip
    def test_numeric_groups_and_users_are_principals(self, users, who):
        policy = _json({"User_List": users, "Cmnd_Specs": [_cmnd([{"username": "ALL"}], True)]})
        found = privilege.findings("h", _sudo(), "", "", None, policy)
        assert [
            (f["package"]["name"], f["rule"]["severity"]) for f in found if f["rule"]["id"] == "triage.sudo_root_rule"
        ] == [(who, "high")]

    def test_root_by_number_is_root_and_a_run_as_root_group_by_number_reaches_root(self):
        policy = _json({"User_List": [{"userid": 0}], "Cmnd_Specs": [_cmnd()]},
                       {"User_List": [{"username": "lee"}], "Cmnd_Specs": [_cmnd([{"usergid": 0}], True, ("/bin/x",))]})  # fmt: skip
        found = _by(privilege.findings("h", _sudo(), "", "", None, policy))["triage.sudo_root_rule"]
        assert [f["package"]["name"] for f in found] == ["lee"]

    def test_an_explicit_password_tag_wins_over_a_global_no_password(self):
        policy = _json({"User_List": [{"username": "pat"}], "Cmnd_Specs": [_cmnd([{"username": "root"}], False, ("/bin/y",))]},
                       defaults=[{"Options": [{"authenticate": False}]}])  # fmt: skip
        found = privilege.findings("h", _sudo(), "pat:x:2001:2001::/h:/bin/bash\n", "", None, policy)
        assert [f["rule"]["severity"] for f in found if f["rule"]["id"] == "triage.sudo_root_rule"] == ["info"]

    @pytest.mark.parametrize("shape", [{"User_List": 5, "Cmnd_Specs": []}, {"User_List": [], "Cmnd_Specs": {}},
                                       {"User_List": [], "Cmnd_Specs": [{"Commands": 7}]}])  # fmt: skip
    def test_a_shape_cvtsudoers_never_writes_makes_the_reading_unusable_not_a_crash(self, shape):
        assert privilege.partial(_sudo(), _json(shape), "", "") is not None

    def test_long_lists_make_the_reading_partial_never_silently_shorter(self):
        many_specs = [_cmnd([{"username": "nobody"}], True, ("/bin/x",))] * 300 + [_cmnd([{"username": "root"}], True)]
        assert privilege.partial(_sudo(), _json({"User_List": [{"username": "m"}], "Cmnd_Specs": many_specs}), "", "")
        runas = (
            [{"username": "root", "negated": True}]
            + [{"username": f"u{i}"} for i in range(1100)]
            + [{"username": "ALL"}]
        )
        assert privilege.partial(
            _sudo(), _json({"User_List": [{"username": "m"}], "Cmnd_Specs": [_cmnd(runas, True)]}), "", ""
        )

    def test_an_empty_reading_where_the_files_hold_rules_is_partial(self):
        assert privilege.partial(_sudo(f"{_name('u')} ALL=(ALL) NOPASSWD: ALL"), "{}", "", "") is not None

    def test_a_policy_that_grants_root_to_very_many_accounts_is_bounded_and_partial(self):
        users = [{"username": f"u{i}"} for i in range(4000)]
        policy = _json(*[{"User_List": users, "Cmnd_Specs": [_cmnd([{"username": "ALL"}], True)]}] * 3)
        assert len(privilege.findings("h", _sudo(), "", "", None, policy)) <= privilege.MAX_RULE_FINDINGS + 10
        assert privilege.partial(_sudo(), policy, "", "") is not None


def test_the_flood_budget_and_the_partial_reading_count_the_same_accounts():
    half = (privilege.MAX_RULE_FINDINGS - 10) // 2  # each rule under the per-rule account limit
    rules = [{"User_List": [{"username": f"u{k}-{i}"} for i in range(half)],
              "Cmnd_Specs": [_cmnd([{"username": "ALL"}], True)]} for k in range(2)]  # fmt: skip
    defaults = [{"Options": [{"authenticate": False}], "Binding": [{"username": f"b{i}"}]} for i in range(200)]
    policy = _json(*rules, {"User_List": [{"username": "attacker"}], "Cmnd_Specs": [_cmnd([{"username": "ALL"}], True)]},
                   defaults=defaults)  # fmt: skip
    names = {f["package"]["name"] for f in privilege.findings("h", _sudo(), "", "", None, policy)}
    assert "attacker" in names and privilege.partial(_sudo(), policy, "", "") is None
