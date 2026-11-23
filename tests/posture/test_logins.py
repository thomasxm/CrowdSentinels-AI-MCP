"""Who may log in with no password, by effect: PAM stacks run as libpam runs them, the trust files
read as glibc's ruserok reads them, and the package truth that tells a vendor's design from a
change. Each expectation follows the libpam or glibc source the module cites.

Service, account and host names are random for every run: no check may depend on one."""

from __future__ import annotations

import base64

import pytest
from tests.posture.test_provenance import _file, _name, _outputs

from src.posture.scanners import logins, provenance, provenance_host

DEBIAN_COMMON_AUTH = "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\tpam_deny.so\nauth\trequired\tpam_permit.so\n"
RHEL_SYSTEM_AUTH = ("auth required pam_env.so\nauth required pam_faildelay.so delay=2000000\n"
                    "auth sufficient pam_unix.so try_first_pass\nauth required pam_deny.so\n")  # fmt: skip
NO_FILES = logins.Facts(securetty=False, nologin=False)


def _in(stack: str, root: bool = False, trusted: bool = False, facts: logins.Facts = NO_FILES, **files: str) -> bool:
    name = _name("s")
    stacks = logins.services({name: stack.split("\n"), **{k: v.split("\n") for k, v in files.items()}})
    return logins.lets_in(stacks[name], root, trusted, facts) is not None


class TestStacksAsLibpamRunsThem:
    @pytest.mark.parametrize("stack", [DEBIAN_COMMON_AUTH, RHEL_SYSTEM_AUTH, "@include common-auth\n",
                                       "auth required pam_unix.so\nauth sufficient pam_permit.so\n", ""])  # fmt: skip
    def test_the_distributions_stacks_a_late_sufficient_and_no_stack_ask_for_a_password(self, stack):
        for root in (False, True):
            assert not _in(stack, root=root, **{"common-auth": DEBIAN_COMMON_AUTH})

    @pytest.mark.parametrize("stack", [
        "auth sufficient pam_permit.so\n@include common-auth\n",
        "auth [success=done default=ignore] pam_permit.so\n" + DEBIAN_COMMON_AUTH,
        "auth [success=2 default=ignore] pam_permit.so\nauth requisite pam_deny.so\nauth requisite pam_deny.so\n"
        "auth required pam_permit.so\n",  # a jump only skips: the success is the last line's
        "auth [default=ignore] pam_exec.so quiet /usr/bin/x\nauth sufficient pam_permit.so\n" + DEBIAN_COMMON_AUTH,
        "AUTH SUFFICIENT pam_permit.so\n",
    ])  # fmt: skip
    def test_a_stack_that_decides_before_any_password_lets_everyone_in(self, stack):
        for root in (False, True):
            assert _in(stack, root=root, **{"common-auth": DEBIAN_COMMON_AUTH})

    def test_securetty_refuses_only_root_and_root_only_where_a_securetty_file_is(self):
        stack = "auth sufficient pam_nologin.so\nauth sufficient pam_securetty.so\n@include common-auth\n"
        files = {"common-auth": DEBIAN_COMMON_AUTH}
        assert _in(stack, **files) and _in(stack, root=True, **files), "no securetty file: root too"
        there = logins.Facts(securetty=True, nologin=False)
        assert _in(stack, facts=there, **files) and not _in(stack, root=True, facts=there, **files)
        # with a securetty file it returns only success, auth_err, service_err or user_unknown (its source)
        rhosts = "auth sufficient pam_securetty.so\nauth sufficient pam_rhosts.so\nauth requisite pam_deny.so\n"
        assert _in(rhosts, root=True, trusted=True, facts=there) and not _in(rhosts, root=True, facts=there)

    def test_a_nologin_file_shuts_out_every_account_but_root(self):
        stack = "auth required pam_nologin.so\nauth required pam_permit.so\n"
        there = logins.Facts(securetty=False, nologin=True)
        assert _in(stack) and not _in(stack, facts=there) and _in(stack, root=True, facts=there)
        assert not _in(stack, facts=logins.Facts()), "not known: posture claims nothing"

    def test_a_stack_decided_by_ignore_lets_no_one_in(self):
        assert not _in("auth required pam_env.so\n")
        assert not _in("auth [default=ok] pam_env.so\nauth required pam_permit.so\n"), "status stays ignore"

    def test_a_module_posture_does_not_know_may_return_anything(self):
        assert not _in("auth sufficient pam_exec.so /usr/bin/x\nauth requisite pam_deny.so\n")
        assert not _in("auth required pam_exec.so /usr/bin/x\nauth sufficient pam_permit.so\n")
        # new_authtok_reqd is ok for optional: the status it leaves is no success (pam_dispatch.c)
        assert not _in("auth optional pam_exec.so /usr/bin/x\nauth sufficient pam_permit.so\n")

    def test_a_trust_file_is_the_only_thing_rhosts_asks_for(self):
        stack = "auth required pam_rhosts.so\nauth required pam_nologin.so\nauth required pam_env.so\n"
        assert _in(stack, trusted=True) and not _in(stack)
        assert not _in("auth required pam_rhosts.so\nauth required pam_unix.so\n", trusted=True), "and a password"

    @pytest.mark.parametrize(("line", "fails"), [
        ("auth sufficient\n", "sufficient"),  # no module: fails with its own control
        ("auth whenever pam_permit.so\n", "bad"),  # a control libpam cannot parse: every action bad
        ("auth [success=ok bogus=ignore] pam_permit.so\n", "bad"),
        ("auth [SUCCESS=done] pam_permit.so\n", "bad"),
        ("auth [success=0] pam_permit.so\n", "bad"),
        ("@include gone\n", "bad"),
        ("auth include gone\n", "bad"),
        ("aut sufficient pam_permit.so\n", "sufficient"),  # an illegal type: an auth line that fails
    ])  # fmt: skip
    def test_a_line_libpam_cannot_use_fails_and_the_rest_still_runs(self, line, fails):
        assert _in(line + "auth sufficient pam_permit.so\n") is (fails == "sufficient")
        assert _in("auth required pam_permit.so\n" + line) is (fails == "sufficient")

    def test_the_first_default_fills_the_codes_not_named(self):
        assert _in("auth [default=done default=bad] pam_permit.so\n")
        assert not _in("auth [default=bad success=bad] pam_permit.so\n")

    def test_a_jump_past_the_end_fails_and_a_jump_counts_a_substack_as_one(self):
        assert not _in(
            "auth required pam_permit.so\nauth [success=3 default=bad] pam_permit.so\nauth required pam_env.so\n"
        )
        files = {"inner": "auth requisite pam_deny.so\nauth requisite pam_deny.so\n"}
        assert _in(
            "auth [success=1 default=bad] pam_permit.so\nauth substack inner\nauth required pam_permit.so\n", **files
        )
        assert not _in("auth [success=1 default=bad] pam_permit.so\nauth required pam_env.so\n"), (
            "a jump grants nothing"
        )

    def test_done_and_die_in_a_substack_end_only_the_substack(self):
        files = {"yes": "auth sufficient pam_permit.so\n", "no": "auth requisite pam_deny.so\n"}
        assert not _in("auth substack yes\nauth requisite pam_deny.so\n", **files)
        assert _in("auth include yes\nauth requisite pam_deny.so\n", **files)
        assert not _in("auth substack no\nauth sufficient pam_permit.so\n", **files), "its failure stands"

    def test_reset_returns_to_the_state_the_stack_had(self):
        assert _in("auth [default=reset] pam_deny.so\nauth required pam_permit.so\n")
        assert not _in("auth required pam_deny.so\nauth [success=reset] pam_permit.so\nauth sufficient pam_unix.so\n")

    def test_comments_continuations_and_a_file_libpam_cannot_read(self):
        assert _in("auth \\\n  sufficient pam_permit.so\n")
        assert not _in("auth sufficient pam_deny.so # \\\npam_permit.so\n")
        assert not _in("auth required pam_permit.so\nauth optional pam_env.so \\")

    def test_includes_that_loop_stay_bounded(self):
        assert not _in("@include a\n", a="@include b\n", b="@include a\n")


class TestTrustFiles:
    def _equiv(self, text: str, owner="0", mode=0o644, link=False, links=1, accounts=()):
        marks = logins.Marks(link, links, accounts)
        path = "/etc/hosts.equiv" if not accounts else f"/home/{accounts[0][0]}/.rhosts"
        return logins.trusts([(path, owner, mode, marks, text.split("\n"))])

    @pytest.mark.parametrize(("text", "any_host", "hosts"), [
        ("+ +\n", True, ()), ("+\n", True, ()), ("+ someone\n", True, ()),
        ("# + +\nBuild01 deploy\n+@ops\n", False, ("build01", "@ops")),
        ("-+\n+ +\n", True, ()),  # glibc reads `-+` as a host named `+`: it shuts out no one
        ("-evil\n+ -bob\n", None, None), (" build01\n+ +\n", None, None),  # a line led by a blank ends the file
    ])  # fmt: skip
    def test_the_entries_ruserok_honours(self, text, any_host, hosts):
        found = self._equiv(text).equiv
        if any_host is None:
            assert found == []
        else:
            assert (found[0].any_host, found[0].hosts) == (any_host, hosts)

    @pytest.mark.parametrize(
        "change", [{"owner": "1000"}, {"mode": 0o664}, {"mode": 0o646}, {"link": True}, {"links": 2}]
    )
    def test_a_file_ruserok_refuses_lets_no_one_in(self, change):
        assert self._equiv("+ +\n", **change).equiv == []

    def test_an_accounts_own_file_may_be_its_own_and_root_is_by_user_id(self):
        found = self._equiv("+ +\n", owner="1000", accounts=(("u", "1000"),))
        assert list(found.own) == ["u"] and not found.root
        found = self._equiv("+ +\n", accounts=(("toor", "0"),))
        assert found.root == {"toor"}


def _host(pam: dict[str, tuple[str, dict]], trust: dict | None = None, verify="", facts: dict | None = None):
    """Both steps' outputs for these PAM files {name: (text, lookup answer)}, trust files
    {path: (text, owner uid, mode, accounts)} and `facts` {path: answer} for the files pam_securetty
    and pam_nologin read (absent: not there)."""
    entries = [("pam", f"/etc/pam.d/{name}", text) for name, (text, _info) in pam.items()]
    table = {f"/etc/pam.d/{name}": info for name, (_t, info) in pam.items()} | (facts or {})
    lines = []
    for path, (text, owner, mode, accounts) in (trust or {}).items():
        entries.append(("trust", path, text))
        table[path] = _file("U", mode, uid=owner, kind="-")
        lines += (
            [f"U\t-\t\tf\t1\t{path}"]
            if not accounts
            else [f"U\t{uid}\t{base64.b64encode(name.encode()).decode()}\tf\t1\t{path}" for name, uid in accounts]
        )
    outputs = _outputs(entries, table)
    outputs["autorun"]["stdout"] += "\n".join(lines) + "\n"
    outputs["verify"]["stdout"] = verify
    return outputs


def _ways(outputs) -> dict[str, tuple[str, str]]:
    return {f["package"]["path"]: (f["rule"]["id"], f["rule"]["severity"]) for f in provenance.findings("h", outputs)
            if f["rule"]["id"].startswith("access.")}  # fmt: skip


class TestJudgedOnTheHost:
    def test_a_vendors_stack_as_shipped_is_shown_and_a_changed_or_added_one_is_high(self):
        stack = "auth required pam_permit.so\n"
        shipped, changed, added = _name("a"), _name("b"), _name("c")
        outputs = _host({shipped: (stack, _file("O", 0o644, kind="-")), changed: (stack, _file("O", 0o644, kind="-")),
                         added: (stack, _file("U", 0o644, kind="-"))},
                        verify=f"??5??????  c /etc/pam.d/{changed}\n")  # fmt: skip
        assert _ways(outputs) == {f"/etc/pam.d/{shipped}": ("access.passwordless_login", "info"),
                                  f"/etc/pam.d/{changed}": ("access.passwordless_login", "high"),
                                  f"/etc/pam.d/{added}": ("access.passwordless_login", "high")}  # fmt: skip
        assert provenance.gaps(outputs) == []

    def test_the_line_that_decides_names_the_file_it_is_in(self):
        service, common = _name("s"), _name("common")
        outputs = _host({service: (f"@include {common}\n", _file("O", 0o644, kind="-")),
                         common: ("auth sufficient pam_permit.so\n", _file("U", 0o644, kind="-"))})  # fmt: skip
        ways = _ways(outputs)
        assert ways == {f"/etc/pam.d/{common}": ("access.passwordless_login", "high")}

    def test_trust_files_are_judged_by_the_services_that_let_someone_in_with_them(self):
        service = _name("r")
        rhosts = "auth required pam_rhosts.so\nauth required pam_nologin.so\nauth required pam_env.so\n"
        trust = {"/etc/hosts.equiv": ("+ +\n", "0", 0o644, ()), "/root/.rhosts": ("+ +\n", "0", 0o600, (("root", "0"),)),
                 "/home/u/.rhosts": ("build01\n", "1000", 0o600, (("u", "1000"),))}  # fmt: skip
        outputs = _host({service: (rhosts, _file("O", 0o644, kind="-"))}, trust)
        assert _ways(outputs) == {"/etc/hosts.equiv": ("access.host_trust", "high"),
                                  "/root/.rhosts": ("access.host_trust", "high"),
                                  "/home/u/.rhosts": ("access.host_trust", "medium")}  # fmt: skip
        assert all(f"through {service}" in f["title"] for f in provenance.findings("h", outputs))

    def test_a_trust_file_nothing_lets_anyone_in_through_is_low_and_a_refused_one_says_nothing(self):
        trust = {
            "/etc/hosts.equiv": ("+ +\n", "0", 0o644, ()),
            "/home/u/.rhosts": ("+ +\n", "0", 0o666, (("u", "1000"),)),
        }
        outputs = _host({_name("s"): (DEBIAN_COMMON_AUTH, _file("O", 0o644, kind="-"))}, trust)
        assert _ways(outputs) == {"/etc/hosts.equiv": ("access.host_trust", "low")}
        assert not [f for f in provenance.findings("h", outputs) if "/home/u/.rhosts" in f["package"]["path"]]

    def test_the_securetty_and_nologin_files_are_looked_up_and_decide(self):
        service = _name("s")
        stack = "auth sufficient pam_securetty.so\nauth requisite pam_deny.so\n"
        pam = {service: (stack, _file("O", 0o644, kind="-"))}
        (free,) = provenance.findings("h", _host(pam))
        assert free["title"].startswith(f"{service}: root (line 1) and an account other than root (line 1) may log in")
        (guarded,) = provenance.findings("h", _host(pam, facts={"/etc/securetty": _file("O", 0o644, kind="-")}))
        assert guarded["title"].startswith(f"{service}: an account other than root (line 1) may log in")


class TestReview:
    """The review of 72219df: host input that crashed or grew without bound, a stack with more runs
    than the old limit, a stack not looked up, and a trust file that is another mechanism's too."""

    @pytest.mark.parametrize("text", ["[\n", "auth required pam_permit.so\n[ [\n", "[[[\n"])
    def test_a_line_of_brackets_is_a_line_that_fails(self, text):
        name = _name("s")
        stack = logins.services({name: text.split("\n")})[name]
        assert stack is not None and stack[-1].module == ""

    @pytest.mark.parametrize("count", ["²", "١", "9" * 5000])
    def test_odd_digits_from_the_host_are_no_number(self, count):
        outputs = _host({}, {})
        outputs["autorun"]["stdout"] += f"U\t-\t\tf\t{count}\t/etc/hosts.equiv\n"
        outputs["lookup"]["stdout"] += f"C\t{count}\tx\n"
        provenance.findings("h", outputs)  # no exception
        assert provenance.parse(outputs["autorun"]).broken >= 1

    def test_many_services_sharing_one_long_stack_stay_bounded(self):
        import resource
        import time

        shared = "".join(f"auth optional pam_env.so x{i}\n" for i in range(990))
        files = {f"s{i:05}": ["@include common"] for i in range(8000)} | {"common": shared.split("\n")}
        start, before = time.process_time(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        stacks = logins.services(files)
        routes, _readers, problems = logins.judge(stacks, logins.Trusts(), NO_FILES)
        assert (
            time.process_time() - start < 10 and resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before < 400_000
        )
        assert (
            routes == []
            and len(problems) == 1
            and "PAM services expand to more lines than posture follows" in problems[0]
        )

    def test_each_stack_runs_once_per_kind_of_account(self):
        import time

        stacks = logins.services(
            {f"s{i}": ["auth sufficient pam_permit.so"] + ["auth optional pam_unknown.so"] * 3 for i in range(40)}
        )  # fmt: skip (each run lets in: every run is followed)
        found = logins.Trusts(own={f"u{i}": [logins.Trust(f"/home/u{i}/.rhosts", True, ())] for i in range(2000)})
        start = time.process_time()
        _routes, _readers, problems = logins.judge(stacks, found, NO_FILES)
        assert time.process_time() - start < 5 and problems == [], "once per kind of account, not once per account"

    def test_trust_lines_past_the_bound_are_said_and_read_in_linear_time(self):
        import time

        outputs = _host({}, {})
        outputs["autorun"]["stdout"] += "".join(f"U\t{1000 + i}\tdQ==\tf\t1\t/home/x/.rhosts\n" for i in range(40000))
        start = time.process_time()
        collected = provenance.parse(outputs["autorun"])
        assert time.process_time() - start < 3 and collected.cut_trust
        assert len(collected.trust["/home/x/.rhosts"].accounts) == provenance_host.MAX_TRUST_LINES

    def test_a_stack_with_many_runs_is_followed_or_said(self):
        many = "".join("auth optional pam_unknown.so\n" for _ in range(6)) + "auth required pam_permit.so\n"
        assert _in("auth sufficient pam_permit.so\n" + many), "past the old limit (5184 runs here) it is still found"
        name = _name("s")
        huge = logins.services(
            {name: (("auth optional pam_unknown.so\n" * 40) + "auth required pam_permit.so\n").split("\n")}
        )
        _routes, _readers, problems = logins.judge(huge, logins.Trusts(), NO_FILES)
        assert problems == [f"1 PAM services have more ways to run than posture follows ({name} ...)"]

    def test_a_stack_that_was_not_looked_up_is_said_not_judged(self):
        service = _name("s")
        outputs = _host({service: ("auth required pam_permit.so\n", _file("O", 0o644, kind="-"))})
        outputs["lookup"]["stdout"] = ""
        assert _ways(outputs) == {}, "neither a high (not known to be changed) nor cleared"
        assert any("was not looked up" in g for g in provenance.gaps(outputs))

    def test_a_trust_file_that_is_another_mechanisms_file_is_judged_as_both(self):
        playbook = provenance.__file__.rsplit("/src/", 1)[0] + "/src/posture/ansible/playbooks/collect_integrity.yml"
        assert '!seen[($1 == "trust") "\\t" $2]++' in open(playbook).read(), "one dedup per kind, not per path"


class TestSecondReview:
    """The re-review of 1b7f521: a long line included again and again, a trust file shared by many
    accounts, and jumps as long as libpam takes."""

    def test_a_long_line_included_many_times_is_expanded_once(self):
        import resource
        import time

        long_line = "auth optional pam_env.so " + " ".join(["ab"] * 300_000)
        files = {"middle": ["@include long"] * 500, "long": [long_line], "svc": ["@include middle"]}
        start, before = time.process_time(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        logins.services(files)
        assert time.process_time() - start < 10
        assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before < 600_000, "kilobytes"

    def test_a_trust_file_shared_by_many_accounts_costs_per_path(self):
        import time

        stacks = logins.services({f"s{i}": ["auth sufficient pam_rhosts.so"] for i in range(200)})
        shared = logins.Trust("/home/shared/.rhosts", True, ())
        found = logins.Trusts(own={f"u{i}": [shared] for i in range(10_000)})
        start = time.process_time()
        _routes, readers, _problems = logins.judge(stacks, found, NO_FILES)
        assert time.process_time() - start < 5 and len(readers["/home/shared/.rhosts"]) == 200

    @pytest.mark.parametrize(("jump", "valid"), [("1000000", True), ("0000001", True), ("2147483647", True),
                                                 ("2147483648", False), ("0", False), ("9" * 5000, False)])  # fmt: skip
    def test_jumps_up_to_int_max(self, jump, valid):
        assert (logins._control(f"[success=ok default={jump}]")[1] != "bad") is valid


class TestThirdReview:
    """The re-review of a5c92f7: a zero-padded jump run, the expansion cache neutral to the budgets,
    flags worked out once per line, trust readers once per file, routes grouped in one pass."""

    def test_a_zero_padded_jump_runs(self):
        jump = "0" * 4300 + "1"
        stacks = logins.services({"svc": [f"auth [success={jump} default=ignore] pam_permit.so",
                                          "auth required pam_deny.so", "auth sufficient pam_permit.so"]})  # fmt: skip
        assert logins.lets_in(stacks["svc"], True, False, NO_FILES) is not None, "the jump skips pam_deny"

    def test_a_service_cut_short_never_spoils_the_files_it_includes(self):
        common = DEBIAN_COMMON_AUTH.split("\n")
        long_one = ["auth required pam_deny.so"] * 1023 + ["@include common-auth"]
        for name in ("aaa", "zzz"):  # before and after sshd
            stacks = logins.services({"common-auth": common, name: long_one,
                                      "sshd": ["auth sufficient pam_permit.so", "@include common-auth"]})  # fmt: skip
            assert stacks[name] is None and stacks["sshd"] is not None

    def test_a_hit_costs_what_reading_afresh_costs(self):
        shared = ["auth substack missing"] * 600
        stacks = logins.services({"shared": shared, "svc-a": ["@include shared"], "svc-b": ["@include shared"]})
        assert stacks["svc-a"] is not None and stacks["svc-b"] is not None
        assert len(stacks["svc-a"]) == len(stacks["svc-b"])

    def test_flags_are_read_once_per_line(self):
        (line,) = logins.services({"svc": ["auth sufficient pam_unix.so nullok try_first_pass"]})["svc"]
        assert line.marks == frozenset({"nullok"})
        (line,) = logins.services({"svc": ["auth optional pam_nologin.so file=/x successok"]})["svc"]
        assert line.marks == frozenset({"file=", "successok"})

    def test_trust_readers_are_one_shared_tuple_per_kind(self):
        stacks = logins.services({f"s{i}": ["auth sufficient pam_rhosts.so"] for i in range(50)})
        found = logins.Trusts(own={f"u{i}": [logins.Trust(f"/home/u{i}/.rhosts", True, ())] for i in range(500)})
        _routes, readers, _problems = logins.judge(stacks, found, NO_FILES)
        assert len(readers) == 500 and len({id(v) for v in readers.values()}) == 1
        assert list(readers["/home/u0/.rhosts"]) == sorted(f"s{i}" for i in range(50))

    def test_without_a_trust_file_or_pam_rhosts_the_trusted_run_is_not_repeated(self, monkeypatch):
        calls = []
        real = logins.lets_in
        monkeypatch.setattr(logins, "lets_in", lambda *a, **k: calls.append(a[2]) or real(*a, **k))
        stacks = logins.services({"svc": ["auth sufficient pam_permit.so"]})
        logins.judge(stacks, logins.Trusts(), NO_FILES)
        assert calls == [False, False], "root and another account, untrusted only"
        calls.clear()
        logins.judge(stacks, logins.Trusts(own={"u": [logins.Trust("/home/u/.rhosts", True, ())]}), NO_FILES)
        assert calls == [False, False], "no pam_rhosts line: the trusted run is the same run"
