"""File modes and unowned files judged against the packages' own record; the package file reader.

Names of packages, programs and paths are random for every run: no check may depend on one."""

import gzip
import hashlib
import io
import json
import secrets
import tarfile
from pathlib import Path

import pytest

from src.posture import package_modes
from src.posture.home import PostureHome
from src.posture.scanners import package_truth


def _name(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4)


def _tar(entries: dict[str, tuple[int, bytes | None]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path, (mode, body) in entries.items():
            info = tarfile.TarInfo("." + path)
            info.mode = mode
            if body is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


def _ar(members: list[tuple[str, bytes]], size_field: str | None = None) -> bytes:
    out = b"!<arch>\n"
    for name, body in members:
        size = size_field if size_field is not None else str(len(body))
        out += f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{size:<10}`\n".encode() + body
        out += b"\n" if len(body) % 2 else b""
    return out


def _deb(files: dict[str, tuple[int, bytes | None]], postinst: str = "", name: str = "x", version: str = "1.0-1",
         arch: str = "amd64") -> bytes:  # fmt: skip
    """A Debian package (ar archive: debian-binary, control.tar.gz, data.tar.gz)."""
    control = {"/control": (0o644, f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n".encode())}
    if postinst:
        control["/postinst"] = (0o755, postinst.encode())
    return _ar([("debian-binary", b"2.0\n"), ("control.tar.gz", gzip.compress(_tar(control))),
                ("data.tar.gz", gzip.compress(_tar(files)))])  # fmt: skip


class TestPackageFile:
    def test_modes_come_from_the_file_list_plus_what_the_install_script_sets(self, tmp_path):
        program, helper, plain = f"/usr/bin/{_name()}", f"/usr/lib/{_name()}/{_name()}", f"/usr/bin/{_name()}"
        deb = tmp_path / "p.deb"
        deb.write_bytes(_deb({"/usr": (0o755, None), program: (0o4755, b"a"), helper: (0o755, b"b"), plain: (0o755, b"c")},
                             postinst=f"#!/bin/sh\nchmod 2755 {helper}\n"))  # fmt: skip
        fields, modes, md5 = package_modes.read_modes(deb, tmp_path / "w")
        assert (modes[program], modes[helper], modes[plain]) == (0o4755, 0o2755, 0o755)
        assert md5[plain] == hashlib.md5(b"c").hexdigest() and fields["Package"] == "x"

    @pytest.mark.parametrize(("script", "bits"), [("chmod u+s {p}", 0o4000), ("chmod g+s {p}", 0o2000),
                                                  ("dpkg-statoverride --update --add root grp 4754 {p}", 0o4000),
                                                  ("chmod o+w {p}", 0o002), ("  # chmod u+s {p}", 0)])  # fmt: skip
    def test_install_script_mode_changes_in_every_spelling_and_comments_are_not_read(self, tmp_path, script, bits):
        path = f"/usr/bin/{_name()}"
        deb = tmp_path / "p.deb"
        deb.write_bytes(_deb({path: (0o755, b"x")}, postinst=script.format(p=path)))
        assert package_modes.read_modes(deb, tmp_path / "w")[1][path] & 0o6002 == bits

    @pytest.mark.parametrize("body", [b"not an ar archive", _ar([("debian-binary", b"2.0\n")], size_field="-60"),
                                      _ar([("debian-binary", b"2.0\n")], size_field="9999")])  # fmt: skip
    def test_what_is_not_a_whole_package_is_refused_at_once(self, tmp_path, body):
        bad = tmp_path / "x.deb"
        bad.write_bytes(body)
        with pytest.raises(package_modes.PackageError):
            package_modes.read_modes(bad, tmp_path / "w")


class TestVerifiedOrNothing:
    """A host decides nothing: not the sources, not what a package says, not what another host is judged by."""

    def _facts(self, deb: bytes, **over) -> package_modes.Facts:
        fields = {"name": "x", "version": "1.0-1", "arch": "amd64", "filename": "pool/main/x/x/x_1.0-1_amd64.deb",
                  "sha256": hashlib.sha256(deb).hexdigest()} | over  # fmt: skip
        return package_modes.Facts(**fields)

    def _serve(self, monkeypatch, deb: bytes) -> list[str]:
        asked: list[str] = []

        def fake(url, destination, **_kw):
            asked.append(url)
            destination.write_bytes(deb)

        monkeypatch.setattr(package_modes, "download", fake)
        return asked

    def _home(self, tmp_path) -> PostureHome:
        home = PostureHome(tmp_path / "ph")
        home.state_dir.mkdir(parents=True, exist_ok=True)
        return home

    def test_a_package_matching_the_hosts_sha256_is_read_and_kept_per_build(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        deb = _deb({path: (0o755, b"x")})
        self._serve(monkeypatch, deb)
        home, facts = self._home(tmp_path), self._facts(deb)
        assert package_modes.modes(home, facts, "ubuntu", [], {path})[path] == 0o755
        kept = json.loads((home.state_dir / "package-modes" / f"{facts.key()}_{facts.sha256}.json").read_text())
        assert kept["modes"][path] == 0o755 and kept["sha256"] == facts.sha256

    def test_a_package_that_is_not_the_installed_one_is_never_read(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        self._serve(monkeypatch, _deb({path: (0o4755, b"x")}))
        monkeypatch.setattr(package_modes, "read_modes", lambda *_a: pytest.fail("read before it was verified"))
        with pytest.raises(package_modes.PackageError, match="not the installed package"):
            package_modes.modes(self._home(tmp_path), self._facts(b"other", sha256="0" * 64), "ubuntu", [], {path})

    def test_a_package_file_naming_another_package_or_version_is_refused(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        deb = _deb({path: (0o755, b"x")}, name="other")
        self._serve(monkeypatch, deb)
        with pytest.raises(package_modes.PackageError, match="another package"):
            package_modes.modes(self._home(tmp_path), self._facts(deb), "ubuntu", [], {path})

    def test_one_hosts_answer_never_vouches_for_another_hosts_build(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        planted, real = _deb({path: (0o4755, b"evil")}), _deb({path: (0o755, b"real")})
        home = self._home(tmp_path)
        self._serve(monkeypatch, planted)
        assert package_modes.modes(home, self._facts(planted), "ubuntu", [], {path})[path] == 0o4755
        asked = self._serve(monkeypatch, real)
        assert package_modes.modes(home, self._facts(real), "ubuntu", [], {path})[path] == 0o755 and asked
        honest = self._facts(real, sha256="", filename="", md5={path: hashlib.md5(b"real").hexdigest()})
        assert package_modes.modes(home, honest, "ubuntu", [], {path})[path] == 0o755

    def test_without_apt_lists_the_hosts_recorded_checksums_must_match(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        deb = _deb({path: (0o755, b"body")})
        self._serve(monkeypatch, deb)
        home = self._home(tmp_path)
        good = self._facts(deb, sha256="", filename="", md5={path: hashlib.md5(b"body").hexdigest()})
        assert package_modes.modes(home, good, "ubuntu", [], {path})[path] == 0o755
        for md5 in ({path: "0" * 32}, {}):
            with pytest.raises(package_modes.PackageError):
                package_modes.modes(home, self._facts(deb, sha256="", filename="", md5=md5), "ubuntu", [], {path})

    def test_a_corrupt_package_is_a_reason_never_an_exception_the_scan_stops_on(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        deb = _ar([("debian-binary", b"2.0\n"), ("control.tar.gz", b"\x1f\x8b\x08\x00" + b"\xff" * 40),
                   ("data.tar.gz", b"\x1f\x8b\x08\x00" + b"\xff" * 40)])  # fmt: skip
        self._serve(monkeypatch, deb)
        with pytest.raises(package_modes.PackageError, match="no verified copy"):
            package_modes.modes(self._home(tmp_path), self._facts(deb), "ubuntu", [], {path})

    def test_sources_are_the_configured_and_official_archives_never_the_hosts(self):
        facts = package_modes.Facts(_name("p"), "1.0", "amd64", "pool/main/p/p/p_1.0_amd64.deb", "a" * 64)
        urls = package_modes._candidates(
            facts, "ubuntu", ["https://mirror.internal/ubuntu", "http://plain/x", "ftp://x/y"]
        )
        assert urls[0] == "https://mirror.internal/ubuntu/pool/main/p/p/p_1.0_amd64.deb"
        assert all(u.startswith("https://") for u in urls) and not any("plain" in u or "ftp" in u for u in urls)
        assert (
            not package_modes.Facts("-rf", "1", "amd64").valid()
            and not package_modes.Facts("p", "1", "a", "../x").valid()
        )


def _owners(*rows: tuple[str, str, str, str, str], extra: str = "") -> dict:
    return {"stdout": "".join("\t".join(row) + "\n" for row in rows) + extra, "rc": 0}


MERGED, SPLIT = "Y\tmerged\n", "Y\tsplit\n"


class TestJudged:
    def _outputs(self, suid=(), writable=(), owners=(), unowned=(), extra=MERGED, manager="dpkg"):
        return {"package_manager": {"msg": manager}, "suid": {"stdout": "".join(p + "\n" for p in suid), "rc": 0},
                "writable": {"stdout": "".join(p + "\n" for p in writable), "rc": 0},
                "owners": _owners(*owners, extra=extra), "unowned": {"stdout": "".join(p + "\n" for p in unowned), "rc": 0},
                "verify": {"stdout": "", "rc": 0}}  # fmt: skip

    def _ids(self, found):
        return {(f["rule"]["id"], f["rule"]["severity"], f["package"]["path"]) for f in found}

    def test_suid_its_package_does_not_set_is_high_and_what_it_sets_is_not_a_finding(self):
        added, intended, pkg = f"/usr/bin/{_name()}", f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(
            suid=[added, intended], owners=[("0", "0", "4755", pkg, added), ("0", "0", "4755", pkg, intended)]
        )
        found = package_truth.findings("h", outputs, {pkg: {added: 0o755, intended: 0o4755}})
        assert self._ids(found) == {("integrity.unexpected_suid", "high", added)}

    def test_more_than_the_package_grants_is_a_finding(self):
        path, pkg = f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(suid=[path], owners=[("0", "0", "4755", pkg, path)])
        assert self._ids(package_truth.findings("h", outputs, {pkg: {path: 0o4750}})) == {
            ("integrity.unexpected_suid", "high", path)
        }

    def test_on_merged_usr_a_package_recording_the_bin_path_owns_the_usr_path(self):
        name, pkg = _name(), _name("pk")
        outputs = self._outputs(suid=[f"/usr/bin/{name}"], owners=[("1", "0", "4755", "", f"/usr/bin/{name}"),
                                                                    ("0", "0", "4755", pkg, f"/bin/{name}")])  # fmt: skip
        assert package_truth.flagged(outputs) == {pkg: {f"/usr/bin/{name}", f"/bin/{name}"}}
        assert self._ids(package_truth.findings("h", outputs, {pkg: {f"/bin/{name}": 0o755}})) == {
            ("integrity.unexpected_suid", "high", f"/usr/bin/{name}")
        }

    def test_on_split_usr_the_bin_path_owns_nothing_in_usr(self):
        from src.posture.scanners import integrity

        name, pkg = _name(), _name("pk")
        outputs = self._outputs(suid=[f"/usr/bin/{name}"], owners=[("1", "0", "4755", "", f"/usr/bin/{name}"),
                                                                    ("0", "0", "755", pkg, f"/bin/{name}")],
                                extra=SPLIT)  # fmt: skip
        assert package_truth.flagged(outputs) == {}
        assert f"/usr/bin/{name}" not in integrity.owned_paths(outputs, [f"/usr/bin/{name}"])

    def test_multi_arch_package_names_are_judged(self):
        path, pkg = f"/usr/lib/x86_64-linux-gnu/{_name()}.so.2", f"{_name('lib')}:amd64"
        outputs = self._outputs(suid=[path], owners=[("0", "0", "4755", pkg, path)])
        assert self._ids(package_truth.findings("h", outputs, {pkg: {path: 0o755}})) == {
            ("integrity.unexpected_suid", "high", path)
        }

    def test_without_the_packages_own_mode_it_is_reported_unconfirmed(self):
        path, pkg = f"/usr/bin/{_name()}", _name("pk")
        found = package_truth.findings(
            "h", self._outputs(suid=[path], owners=[("0", "0", "4755", pkg, path)]), {pkg: None}
        )
        assert (
            self._ids(found) == {("integrity.unexpected_suid", "medium", path)} and "not confirmed" in found[0]["title"]
        )

    def test_a_recorded_dpkg_override_is_listed_not_flagged_unless_the_file_has_more(self):
        path, pkg = f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(
            suid=[path], owners=[("0", "0", "2755", pkg, path)], extra=MERGED + f"S\troot g 2755 {path}\n"
        )
        assert self._ids(package_truth.findings("h", outputs, {pkg: {path: 0o755}})) == {
            ("integrity.mode_override", "info", path)
        }
        outputs = self._outputs(
            suid=[path], owners=[("0", "0", "6755", pkg, path)], extra=MERGED + f"S\troot g 2755 {path}\n"
        )
        assert self._ids(package_truth.findings("h", outputs, {pkg: {path: 0o755}})) == {
            ("integrity.unexpected_suid", "high", path)
        }

    def test_writable_files_unowned_or_against_their_package_judged_by_their_real_mode(self):
        system, packaged, named, pkg = f"/etc/{_name()}", f"/usr/share/{_name()}", "/etc/shadow", _name("pk")
        outputs = self._outputs(writable=[system, packaged, named],
                                owners=[("1", "0", "646", "", system), ("0", "0", "666", pkg, packaged),
                                        ("0", "0", "640", "passwd", named)])  # fmt: skip
        found = package_truth.findings("h", outputs, {pkg: {packaged: 0o644}, "passwd": {named: 0o640}})
        assert self._ids(found) == {
            ("integrity.writable_file", "high", system),
            ("integrity.mode_drift", "high", packaged),
        }

    def test_rpm_uses_its_own_mode_check(self):
        changed, same, pkg = f"/usr/bin/{_name()}", f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(suid=[changed, same], owners=[("0", "0", "4755", pkg, changed), ("0", "0", "4755", pkg, same)],
                                manager="rpm")  # fmt: skip
        outputs["verify"] = {"stdout": f".M....... {changed}\n", "rc": 1}
        assert self._ids(package_truth.findings("h", outputs, {})) == {("integrity.unexpected_suid", "high", changed)}

    def test_unowned_programs_high_in_system_folders_inventory_under_usr_local(self):
        system, local = f"/usr/lib/{_name()}/{_name()}.so", f"/usr/local/bin/{_name()}"
        found = package_truth.findings("h", self._outputs(unowned=[system, local]), {})
        assert self._ids(found) == {
            ("integrity.unowned_program", "high", system),
            ("integrity.unowned_program", "info", local),
        }

    def test_unreadable_folders_or_a_cut_list_retire_nothing(self):
        outputs = self._outputs()
        outputs["unowned"] = {"stdout": "", "rc": 1, "stderr": "find: '/etc/x': Permission denied"}
        assert any("not readable" in g for g in package_truth.gaps(outputs))
        outputs["unowned"] = {"stdout": "".join(f"/usr/bin/{i}\n" for i in range(2000)), "rc": 0}
        assert any("more files" in g for g in package_truth.gaps(outputs))
        outputs["unowned"] = {"stdout": "", "rc": 1, "stderr": "find: '/usr/lib32': No such file or directory"}
        assert package_truth.gaps(outputs) == []

    @pytest.mark.parametrize("result", [{"failed": True, "msg": "The command action failed to execute in the expected time frame"},
                                        {"stdout": "/x\n", "rc": 0, "truncated": True}, {"stdout": "", "rc": 2}])  # fmt: skip
    def test_a_step_that_stopped_was_cut_or_failed_retires_nothing(self, result):
        for name in ("writable", "unowned"):
            outputs = self._outputs()
            outputs[name] = result
            assert any(g.startswith(name) for g in package_truth.gaps(outputs))

    def test_flagged_files_beyond_what_the_owner_lookup_took_make_the_host_partial(self):
        looked, missed, pkg = f"/usr/bin/{_name()}", f"/usr/sbin/{_name()}", _name("pk")
        outputs = self._outputs(writable=[looked, missed], owners=[("0", "0", "666", pkg, looked)])
        assert any("looks up" in g for g in package_truth.gaps(outputs))


def test_facts_parse_only_what_the_host_loop_prints():
    pkg = _name("pk")
    lines = ["O\tubuntu", f"P\t{pkg}\t{pkg}\t2:1.0-1\tamd64", f"F\t{pkg}\tpool/main/x/{pkg}/{pkg}_1.0-1_amd64.deb",
             f"H\t{pkg}\t{'b' * 64}", f"M\t{pkg}\t{'c' * 32}  usr/bin/{pkg}", "junk", "P\tonly\ttwo"]  # fmt: skip
    distro, facts = package_modes.parse_facts(lines)
    assert distro == "ubuntu" and set(facts) == {pkg}
    assert facts[pkg].md5 == {f"/usr/bin/{pkg}": "c" * 32} and facts[pkg].deb_name() == f"{pkg}_1.0-1_amd64.deb"


def test_with_downloads_turned_off_owned_files_are_reported_unconfirmed(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from src.posture import integrity as layer

    path, pkg = f"/usr/bin/{_name()}", _name("pk")
    outputs = {"package_manager": {"msg": "dpkg"}, "suid": {"stdout": path + "\n"},
               "owners": _owners(("0", "0", "4755", pkg, path))}  # fmt: skip
    config = SimpleNamespace(data_sources=SimpleNamespace(package_downloads=False))
    monkeypatch.setattr(layer, "load_posture_config", lambda home: SimpleNamespace(config=config))
    references, notes = layer._references(SimpleNamespace(home=PostureHome(tmp_path)), outputs)
    assert references == {pkg: None} and "turned off" in notes[0]


def _script(name: str) -> str:
    import yaml

    play = Path(package_truth.__file__).parents[1] / "ansible" / "playbooks" / "collect_integrity.yml"
    return {t["name"]: t for t in yaml.safe_load(play.read_text())[0]["tasks"]}[name]["vars"]["script"]


def _stubs(folder: Path, **programs: str) -> dict[str, str]:
    import os

    folder.mkdir(parents=True, exist_ok=True)
    for name, body in programs.items():
        (folder / name.replace("_", "-")).write_text(f"#!/bin/sh\n{body}\n")
        (folder / name.replace("_", "-")).chmod(0o755)
    return {**os.environ, "PATH": f"{folder}:/usr/bin:/bin", "LC_ALL": "C"}


def test_the_owner_lookup_reads_multi_arch_names_and_says_whether_usr_is_merged(tmp_path):
    import subprocess

    target = tmp_path / "lib.so.2"
    target.write_bytes(b"x")
    env = _stubs(tmp_path / "bin", dpkg_query='[ "$1" = -S ] && { echo "libz9:amd64: $3"; exit 0; }; exit 1')
    out = subprocess.run(["sh", "-c", _script("collect: owners"), "posture-owners", "dpkg", str(target)], env=env,
                         capture_output=True, text=True, check=True).stdout.splitlines()  # fmt: skip
    assert out[0] in ("Y\tmerged", "Y\tsplit")
    assert f"0\t0\t{oct(target.stat().st_mode & 0o7777)[2:]}\tlibz9:amd64\t{target}" in out


def test_the_unowned_list_counts_a_local_diversions_moved_original_as_packaged(tmp_path):
    import subprocess

    env = _stubs(tmp_path / "bin", cat="echo /usr/sbin/initctl",
                 dpkg_divert="echo 'local diversion of /usr/sbin/initctl to /usr/sbin/initctl.distrib'",
                 find='printf "%s\\n" /usr/sbin/initctl /usr/sbin/initctl.distrib /usr/sbin/planted')  # fmt: skip
    out = subprocess.run(["sh", "-c", _script("collect: unowned"), "posture-unowned", "dpkg"], env=env,
                         capture_output=True, text=True, check=True).stdout.split()  # fmt: skip
    assert out == ["/usr/sbin/initctl", "/usr/sbin/planted"], "the moved original is packaged; its replacement is not"


def test_the_host_scripts_pass_host_data_only_as_checked_arguments():
    owners, unowned = _script("collect: owners"), _script("collect: unowned")
    assert "case \"$pkg\" in ''|-*|*[!a-z0-9+.:-]*) continue" in owners, "only plain package names are used"
    assert owners.rstrip().endswith("exit 0") and "/var/lib/dpkg/statoverride" in owners
    assert "-name '*.so.[0-9]*'" in unowned and "head -n 2000" in unowned, "versioned libraries only; bounded"


def test_the_unowned_list_counts_what_is_at_a_local_diversions_source_as_unpackaged(tmp_path):
    import subprocess

    env = _stubs(tmp_path / "bin", cat="echo /usr/sbin/sshd",
                 dpkg_divert="echo 'local diversion of /usr/sbin/sshd to /usr/sbin/sshd.real'",
                 find='printf "%s\\\\n" /usr/sbin/sshd /usr/sbin/sshd.real')  # fmt: skip
    out = subprocess.run(["sh", "-c", _script("collect: unowned"), "posture-unowned", "dpkg"], env=env,
                         capture_output=True, text=True, check=True).stdout.split()  # fmt: skip
    assert out == ["/usr/sbin/sshd"], "the moved-aside original is the package's; what replaced it is not"


def test_a_writable_name_with_a_line_break_or_a_failed_lookup_retires_nothing():
    path, pkg = f"/usr/share/{_name()}", _name("pk")
    judged = TestJudged()
    outputs = judged._outputs(writable=[path], owners=[("0", "0", "-", pkg, path)])
    assert any("could not be looked up" in g for g in package_truth.gaps(outputs))
    outputs = judged._outputs(owners=[])
    outputs["writable"] = {"stdout": f"{package_truth.LINE_BREAK}\n", "rc": 0}
    assert any("line break" in g for g in package_truth.gaps(outputs))


def test_a_mode_an_install_script_sets_numerically_is_the_packages(tmp_path):
    path = f"/usr/bin/{_name()}"
    deb = tmp_path / "p.deb"
    deb.write_bytes(_deb({path: (0o700, b"x")}, postinst=f"chmod 04755 {path}\n"))
    assert package_modes.read_modes(deb, tmp_path / "w")[1][path] == 0o4755
